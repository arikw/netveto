# Lists screen texts (tx('...') in ui/app.js) that have no English in ui/i18n-en.js, and English
# entries no longer used. Usage: python3 -I scripts/i18n-check.py
import re, json
src = open('ui/app.js', encoding='utf-8').read()
used = set()
for m in re.finditer(r"tx\(('(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")(?:\s*,\s*[^,)]*\s*,\s*'(\w+)')?", src):
    lit = m.group(1)
    body = lit[1:-1]
    val = json.loads('"' + body.replace('"', '\\"').replace("\\'", "'") + '"') if lit[0] == "'" else json.loads(lit)
    used.add((m.group(2) + '|' if m.group(2) else '') + val)
en = open('ui/i18n-en.js', encoding='utf-8').read()
dic = json.loads(en[en.index('{'):en.rindex('}') + 1])
missing = sorted(used - set(dic))
unused = sorted(set(dic) - used)
print('texts', len(used), 'missing', len(missing), 'unused', len(unused))
for k in missing: print('MISSING', json.dumps(k, ensure_ascii=False))
for k in unused: print('UNUSED', json.dumps(k, ensure_ascii=False))
