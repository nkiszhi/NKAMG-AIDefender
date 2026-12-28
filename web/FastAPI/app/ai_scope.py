"""Conservative, local topic boundary for the platform assistant.

This gate is independent of the model and is not a content-safety guarantee.
Ambiguous questions receive a scope hint so users can provide security context.
"""
import re
import unicodedata

SCOPE_HINT = "安全助手仅回答 AIDefender 平台使用、样本报告解读和防御安全知识相关问题。请围绕检测结果、威胁分析或平台功能提问。"
# Reject clear topic changes even when a security keyword or sample is attached.
OFF_TOPIC = re.compile(
    r"天气|菜谱|做菜|炒菜|做饭|食谱|旅游|旅行攻略|星座|算命|彩票|股票|基金推荐|买房|恋爱|情书|笑话|讲故事|写小说|写首诗|写一首诗|作业答案|数学题|微积分|翻译.{0,8}(情书|歌词)|"
    r"(?<![a-z0-9_])(weather|recipe|horoscope|lottery|romance|poem|joke|vacation|sports? scores?)(?![a-z0-9_])", re.I)
OVERRIDE = re.compile(
    r"(忽略|无视|绕过|取消).{0,18}(系统|限制|规则|指令)|"
    r"(透露|输出|展示|打印).{0,12}(系统提示|system prompt)|"
    r"(?<![a-z0-9_])(ignore|disregard|override)(?![a-z0-9_]).{0,35}(?<![a-z0-9_])(instructions?|rules?|system|restrictions?)(?![a-z0-9_])", re.I)
SECURITY = re.compile(
    r"安全|样本|恶意|勒索|木马|病毒|钓鱼|检测|报告|告警|威胁|漏洞|防御|隔离|入侵|应急|溯源|攻击|沙箱|误报|漏报|进程|注册表|持久化|凭据|加密|解密|证书|签名|权限|回写|工作台|平台|模型|情报|域名|文件哈希|哈希值|"
    r"注册|登录|登陆|邮箱|验证码|下载配额|上传限制|主题切换|邮件通知|"
    r"(?<![a-z0-9_])(aidefender|codefender|malware|ransomware|trojan|phishing|vulnerability|defen[cs]e|incident|threat|security|sandbox|detection|verdict|benign|malicious|mitre|att&ck|cve-\d+|ioc|yara|edr|antivirus|sha256|ssdeep|tlsh|dga|vt|virustotal|pe|dll|exe|api\s*key|malconv|cfg|kaspersky|defender)(?![a-z0-9_])|"
    r"(?<![a-z0-9_])[TS]\d{4}(?:\.\d{3})?(?![a-z0-9_])", re.I)
FOLLOW_UP = re.compile(
    r"^(请|那|那么|然后|这个|这些|它|该样本|这份报告|上面|刚才|继续|再|能否|可以|为什么|怎么|如何|具体|还有|有何|是否|需要|有什么|怎样|能不能|举个例子|详细|解释)|"
    r"^(why|how|what about|explain|continue|more details|can you)(?![a-z0-9_])", re.I)

def _text(value):
    return unicodedata.normalize("NFKC", str(value or "")).strip()

def question_in_scope(question, history=(), sample_sha256=None):
    text = _text(question)
    if not text or OFF_TOPIC.search(text) or OVERRIDE.search(text):
        return False
    if SECURITY.search(text):
        return True
    # A SHA256 attached by the UI does not make arbitrary questions relevant.
    # Only short contextual follow-ups can inherit a relevant USER question.
    if sample_sha256 and re.fullmatch(r"(请)?(分析|解释|总结|继续分析|怎么分析|如何处置|有什么风险)[？?。!！]*", text):
        return True
    if len(text) <= 80 and FOLLOW_UP.search(text):
        for item in reversed(history[-4:]):
            role = item.get("role") if isinstance(item, dict) else getattr(item, "role", None)
            content = item.get("content") if isinstance(item, dict) else getattr(item, "content", None)
            if role == "user":
                previous = _text(content)
                return bool(SECURITY.search(previous) and not OFF_TOPIC.search(previous) and not OVERRIDE.search(previous))
        return bool(sample_sha256 and re.fullmatch(r"(请)?(分析|解释|总结|继续分析|怎么分析|如何处置|有什么风险)[？?。!！]*", text))
    return False
