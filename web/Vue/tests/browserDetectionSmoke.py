"""Exercise browser detection entry points against a configured deployment.

Requires Playwright and Edge. Account checks use TXY_ACCEPTANCE_EMAIL and
TXY_ACCEPTANCE_PASSWORD. Credentials and session contents are never printed.
"""
import argparse
import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base-url', required=True)
    parser.add_argument('--sample', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--preview-dist', type=Path)
    parser.add_argument('--screenshots', type=Path)
    parser.add_argument('--width', type=int, default=1440)
    args = parser.parse_args()
    base = args.base_url.rstrip('/') + '/'
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel='msedge')
        context = browser.new_context(viewport={'width': args.width, 'height': 1000})
        page = context.new_page()
        page.set_default_timeout(20000)
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        if args.preview_dist:
            dist = args.preview_dist.resolve()
            page.route(base, lambda route: route.fulfill(path=str(dist / 'index.html')))
            page.route('**/assets/*', lambda route: route.fulfill(
                path=str(dist / 'assets' / route.request.url.split('/')[-1])))
        page.goto(base, wait_until='domcontentloaded')
        expect(page.locator('#tool-tab-url')).to_be_visible()

        # Set the stale cookie after page initialization so /auth/me cannot
        # clear it before the detection routes themselves are exercised.
        for tab in ['url', 'search', 'file']:
            page.locator('#tool-tab-' + tab).click()
            context.add_cookies([{'name': 'aidefender_session', 'value': 'expired-smoke-session', 'url': base}])
            if tab == 'url':
                expect(page.locator('.url-panel input')).to_have_count(1)
                page.locator('.guest-url-search input').fill('example.com')
                page.locator('.guest-url-search button').click()
                expect(page.locator('.url-result-overview')).to_be_visible()
                expect(page.locator('.portal-query-result .model-score-card')).to_have_count(10)
                nav = page.locator('.workbench-tabs').bounding_box()
                report = page.locator('.portal-analysis-page').bounding_box()
                assert report['y'] > nav['y'] + nav['height'], 'URL result must follow the input area'
                expect(page.locator('.models-collapse .el-collapse-item.is-active')).to_have_count(0)
            elif tab == 'search':
                expect(page.locator('.url-result-overview')).not_to_be_visible()
                page.locator('.hash-search input').fill(args.sha256)
                page.locator('.hash-search button[type=submit]').click()
                expect(page.locator('.results .model-score-card')).to_have_count(33)
                expect(page.locator('.results .model-score-card').first).to_be_visible()
            else:
                expect(page.locator('.results')).not_to_be_visible()
                page.locator('input[type=file]').first.set_input_files(args.sample)
                expect(page.locator('.results .model-score-card')).to_have_count(33, timeout=120000)
                expect(page.locator('.results .model-score-card').first).to_be_visible()
            assert not any(cookie['name'] == 'aidefender_session' for cookie in context.cookies())
            assert page.evaluate('document.documentElement.scrollWidth') <= args.width
            if args.screenshots:
                page.screenshot(animations='disabled', path=str(args.screenshots / f'guest-{tab}-{args.width}.png'), full_page=True)
            print('PASS guest', tab, args.width, flush=True)

        email = os.environ.get('TXY_ACCEPTANCE_EMAIL')
        password = os.environ.get('TXY_ACCEPTANCE_PASSWORD')
        if email and password:
            page.reload(wait_until='domcontentloaded')
            page.get_by_role('button', name='登录', exact=True).first.click()
            page.locator('.portal-auth-modal input[type=email]').fill(email)
            page.locator('.portal-auth-modal input[type=password]').fill(password)
            page.locator('.portal-auth-submit').click()
            expect(page.get_by_role('search').get_by_label('威胁搜索')).to_be_visible()
            print('PASS real account login', flush=True)
            for theme in ['dark', 'light']:
                search = page.get_by_role('search')
                search.get_by_label('威胁搜索').fill('https://example.com/')
                search.locator('button[type=submit]').click()
                expect(page.locator('.url-result-overview')).to_be_visible()
                expect(page.locator('.portal-query-result .model-score-card')).to_have_count(10)
                expect(page.locator('.portal-analysis-error')).to_have_count(0)
                if args.screenshots:
                    page.screenshot(animations='disabled', path=str(args.screenshots / f'account-url-{theme}-{args.width}.png'), full_page=True)
                page.locator('.portal-analysis-heading .back-button').click()
                expect(page.get_by_role('search')).to_be_visible()
                search = page.get_by_role('search')
                search.get_by_label('威胁搜索').fill(args.sha256)
                search.locator('button[type=submit]').click()
                # Higher roles may use the full intelligence report instead of
                # the basic SHA lookup. Either route must show a real report.
                expect(page.locator('.portal-analysis-error')).to_have_count(0)
                expect(page.locator('.portal-query-result, .results, .sample-report-panel').first).to_be_visible()
                page.goto(base, wait_until='domcontentloaded')
                expect(page.get_by_role('search')).to_be_visible()
                if theme == 'dark':
                    page.get_by_role('button', name='切换浅色主题', exact=True).click()
                print('PASS account URL and SHA', theme, flush=True)
            page.goto(base, wait_until='domcontentloaded')
            expect(page.get_by_role('search')).to_be_visible()
            upload_menu = page.locator('summary[aria-label="上传文件或文件夹"]')
            if upload_menu.count():
                upload_menu.click()
                with page.expect_file_chooser() as chooser:
                    page.get_by_role('button', name='选择文件', exact=True).click()
                chooser.value.set_files(args.sample)
            else:
                with page.expect_file_chooser() as chooser:
                    page.get_by_role('button', name='选择文件', exact=True).click()
                chooser.value.set_files(args.sample)
            expect(page.locator('.results .model-score-card')).to_have_count(33, timeout=120000)
            expect(page.locator('.results .model-score-card').first).to_be_visible()
            assert page.evaluate('document.documentElement.scrollWidth') <= args.width
            print('PASS account file', args.width, flush=True)
        assert not errors, errors
        browser.close()


if __name__ == '__main__':
    main()
