"""CSV shared by task center exports and batch completion mail."""
import csv
import io
import unicodedata


ENSEMBLE = '集成结果'


def _spreadsheet_cell(value):
    if isinstance(value, str) and (
        unicodedata.normalize('NFKC', value).lstrip().startswith(('=', '+', '-', '@'))
        or value.startswith(('\t', '\r', '\n'))
    ):
        return "'" + value
    return value


def batch_csv(batch):
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    model_names = dict.fromkeys(
        name for item in batch['items']
        for name in (item['result'] or {}).get('exe_result', {})
        if name != ENSEMBLE
    )
    columns = ['相对路径', '文件名', 'SHA256', '字节数', '状态', '检测结论',
               '检测名称', '错误码', '模型版本', '完成时间', '联合评分']
    for name in model_names:
        columns.extend((f'{name} 评分', f'{name} 结果'))
    writer.writerow(map(_spreadsheet_cell, columns))
    for item in batch['items']:
        result = item['result'] or {}
        verdict = {True: '检出风险', False: '未检出'}.get(result.get('is_malicious'), '')
        path = item['relative_path']
        model_results = result.get('exe_result', {})
        fields = [path, path.rsplit('/', 1)[-1], item['sha256'] or item['expected_sha256'],
                  item['file_size'] or item['expected_size'], item['status'], verdict,
                  result.get('virus_name'), item['error_code'], result.get('model_version'),
                  item['updated_at'] if item['status'] in ('completed', 'failed', 'cancelled') else '',
                  model_results.get(ENSEMBLE, {}).get('probability')]
        for name in model_names:
            model = model_results.get(name, {})
            fields.extend((model.get('probability'), model.get('result')))
        writer.writerow(map(_spreadsheet_cell, fields))
    return output.getvalue().encode('utf-8-sig')
