import re
from typing import List, Dict, Optional, Any

def extract_java_functions(content: str) -> List[Dict[str, Any]]:
    method_pattern = r'(public|private|protected)\s+(?:static\s+)?(\w+)\s+(\w+)\s*\([^)]*\)(?:\s+throws\s+[\w\s,]+)?\s*\{'

    functions = []
    for match in re.finditer(method_pattern, content):
        full_code = _extract_block(content, match.start())
        if not full_code:
            continue
        body = _extract_body(full_code)
        if body:
            functions.append({'function_name': match.group(3), 'body': body})

    return functions


def _extract_block(content: str, start: int) -> Optional[str]:
    count = 0
    for i in range(start, len(content)):
        if content[i] == '{':
            count += 1
        elif content[i] == '}':
            count -= 1
            if count == 0:
                return content[start:i + 1]
    return None


def _extract_body(full_function: str) -> Optional[str]:
    first = full_function.find('{')
    last = full_function.rfind('}')
    if first == -1 or last == -1:
        return None
    return _clean(full_function[first + 1:last])


def _clean(code: str) -> str:
    code = re.sub(r'/\*.*?\*/', '', code, flags=re.DOTALL)
    code = re.sub(r'//.*?$', '', code, flags=re.MULTILINE)
    return re.sub(r'\s+', ' ', code).strip()
