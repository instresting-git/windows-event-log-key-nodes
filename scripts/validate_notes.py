#!/usr/bin/env python3
"""Validate all XPath expressions in batch notes against Microsoft Event Log XPath subset
and the actual field sets extracted from the repository's 278 EVTX files."""
import sys, os, re, json, glob, xml.etree.ElementTree as ET
from collections import defaultdict, Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.chdir(ROOT)

lookup_list = json.load(open('analysis/eid_lookup_index.json'))
# Index by (provider, eid) and by (channel, provider, eid)
by_pe = defaultdict(list)
by_cpe = {}
for r in lookup_list:
    by_pe[(r['provider'], r['eid'])].append(r)
    by_cpe[(r['channel'], r['provider'], r['eid'])] = r

FORBIDDEN_FUNCS = ['contains(', 'not(', 'starts-with(', 'starts_with(', 'ends-with(', 'endswith(',
                   'local-name(', 'text(', 'last(', 'name(', 'string(', 'count(', 'normalize-space(']

def top_level_structure(xp):
    """Return list of top-level tokens: (kind, text). Verify it's a single *[...] expression."""
    # Strip outer whitespace
    xp = xp.strip()
    if not xp:
        return 'empty', []
    # Check forbidden patterns
    errors = []
    xp_nq = ''  # xpath with quoted strings masked
    in_q = None
    for ch in xp:
        if in_q:
            if ch == in_q:
                in_q = None
            xp_nq += ' '
        else:
            if ch in ("'", '"'):
                in_q = ch
                xp_nq += ' '
            else:
                xp_nq += ch
    if in_q:
        errors.append('unbalanced quote')
    for f in FORBIDDEN_FUNCS:
        if f in xp_nq.lower():
            errors.append(f'forbidden func {f}')
    if '//' in xp_nq:
        errors.append('descendant axis //')
    if '@Guid' in xp_nq or '@guid' in xp_nq:
        errors.append('uses @Guid filter')
    if re.search(r'\bLevel\s*=', xp_nq):
        errors.append('filters on Level=')
    if not xp.startswith('*[') and not xp.startswith('Event['):
        errors.append('does not start with *[ or Event[')

    # Check bracket depth returns to 0 before end
    depth_sq = 0
    depth_rd = 0
    in_q = None
    first_close_pos = None
    for i, ch in enumerate(xp):
        if in_q:
            if ch == in_q: in_q = None
            continue
        if ch in ("'", '"'):
            in_q = ch; continue
        if ch == '[':
            depth_sq += 1
        elif ch == ']':
            depth_sq -= 1
            if depth_sq < 0:
                errors.append(f'extra ] at pos {i}')
                depth_sq = 0
            if depth_sq == 0 and first_close_pos is None and i > 1 and xp[:1] == '*':
                first_close_pos = i
        elif ch == '(':
            depth_rd += 1
        elif ch == ')':
            depth_rd -= 1
            if depth_rd < 0:
                errors.append(f'extra ) at pos {i}')
                depth_rd = 0
    if depth_sq != 0:
        errors.append(f'unbalanced square brackets (net {depth_sq})')
    if depth_rd != 0:
        errors.append(f'unbalanced parens (net {depth_rd})')
    if first_close_pos is not None and first_close_pos < len(xp) - 1:
        tail = xp[first_close_pos+1:].strip()
        if tail:
            errors.append(f'top-level trailing after first *[]: {tail[:40]!r}')
    # XML well-formedness test (wrap in Select)
    xml_str = f'<QueryList><Query Id="0"><Select Path="X">{xp}</Select></Query></QueryList>'
    try:
        ET.fromstring(xml_str)
    except ET.ParseError as e:
        errors.append(f'XML parse error ({e}) — escape & < > or check quotes')
    return errors

XPATH_LITERAL_RE = re.compile(r'(?:`\s*)?(\*\[.+?\]|Event\[.+?\])(?:\s*`)?')

def extract_xpaths(text):
    """提取主要的 Windows Event Log XPath。
    跳過明確標示為 SIEM/lxml-only 的子字串參考（contains()/not()///Event 等），
    以及明確標示為 Get-WinEvent 直接查詢、非 <Select> XML 的 raw <= / >= 表示式。"""
    found = []
    seen = set()
    for line in text.splitlines():
        # 跳過整行標示為 SIEM / lxml 子字串參考的補充
        if '子字串比對參考' in line or '僅供 SIEM' in line or 'SIEM / Python 完整 XPath' in line or '非 WEV XPath' in line or '非 WEV' in line:
            continue
        for m in re.finditer(r'`([^`\n]+)`', line):
            s = m.group(1).strip()
            if s.startswith('*[', 0) or s.startswith('Event['):
                # 明確標示為 Get-WinEvent 直接查詢且含 raw < > 比較：屬原生引擎補充，不計入 XML Select 驗證
                if ('Get-WinEvent' in line or '直接查詢' in line or '非標準 XPath' in line) and ('<' in s or '>' in s):
                    continue
                if s not in seen:
                    seen.add(s); found.append(s)
    return found

def validate_file(md_path):
    text = open(md_path, encoding='utf-8').read()
    # split by top-level h2 sections `## ` to associate with specific repo file
    sections = re.split(r'(?m)^## ', text)
    file_report = []
    all_xp_count = 0
    err_counter = Counter()
    total_err = 0
    for sec in sections[1:]:
        header_line = sec.splitlines()[0].strip()
        fm = re.match(r'^`([^`]+)`', header_line)
        rel = fm.group(1) if fm else header_line[:80]
        xps = extract_xpaths(sec)
        # Also catch XPath lines without backticks: lines starting with "- ...：*[" or lines containing "XPath：" then `*[` already covered
        all_xp_count += len(xps)
        sec_errs = []
        for xp in xps:
            errs = top_level_structure(xp)
            # Extract Provider and EventID constraints in System block for field validation
            prov_m = re.search(r"Provider\[@Name='([^']+)'\]", xp)
            # Support combined EventID clauses such as (EventID=1 or EventID=8 or EventID=11)
            sys_m = re.search(r"System\[(.*?)\]", xp)
            sys_txt = sys_m.group(1) if sys_m else xp
            eid_list = re.findall(r"EventID=(\d+)", sys_txt) or re.findall(r"EventID=(\d+)", xp)
            if eid_list:
                eid = '/'.join(eid_list)
                prov = prov_m.group(1) if prov_m else None
                candidates = []
                for eid_item in eid_list:
                    if prov:
                        candidates.extend(by_pe.get((prov, eid_item), []))
                    else:
                        # match all providers with these eids — union their fields
                        for (p, e), lst in by_pe.items():
                            if e == eid_item:
                                candidates.extend(lst)
                if candidates:
                    valid_fields = set()
                    valid_ud_leaves = set()
                    max_unnamed = 0
                    for c in candidates:
                        valid_fields |= set(c['named_fields'].keys())
                        valid_ud_leaves |= set(c['user_data_leaf_keys'].keys())
                        if c['unnamed_counts']:
                            max_unnamed = max(max_unnamed, max(int(k) for k in c['unnamed_counts'].keys()))
                    # check Data[@Name='...']
                    for fn in re.findall(r"Data\[@Name='([^']+)'\]", xp):
                        if fn not in valid_fields:
                            errs.append(f"field '{fn}' not in EventData of EID {eid} ({prov or 'any'})")
                    # check UserData/*/<Tag>
                    for m2 in re.finditer(r"UserData/\*/([A-Za-z_][A-Za-z0-9_]*)", xp):
                        tag = m2.group(1)
                        if tag not in valid_ud_leaves and valid_ud_leaves:
                            errs.append(f"UserData tag '{tag}' not in EID {eid} UserData ({sorted(valid_ud_leaves)[:8]})")
                    # check Data[N] positional (not preceded by @Name... e.g. Data[1])
                    for m3 in re.finditer(r"\bData\[(\d+)\]", xp):
                        k = int(m3.group(1))
                        if max_unnamed == 0:
                            errs.append(f"Data[{k}] positional used on EID {eid} that has 0 unnamed Data")
                        elif k > max_unnamed:
                            errs.append(f"Data[{k}] exceeds max unnamed Data count ({max_unnamed}) of EID {eid}")
            for e in set(errs):
                err_counter[e.split(' (')[0][:60] if False else e] += 1
            if errs:
                total_err += len(errs)
                sec_errs.append((xp, errs))
        if sec_errs:
            file_report.append((rel, len(xps), sec_errs))
    return all_xp_count, total_err, file_report, err_counter

if __name__ == '__main__':
    targets = sys.argv[1:] or sorted(glob.glob('analysis/notes/batch_*.md'))
    grand_xp = 0
    grand_err = 0
    for t in targets:
        if not os.path.exists(t):
            continue
        cnt, ecnt, rep, ectr = validate_file(t)
        grand_xp += cnt
        grand_err += ecnt
        print(f"\n=== {t}: {cnt} XPath, {len(rep)} sections with issues, {ecnt} total errors ===")
        if ecnt:
            for rel, n, errs in rep:
                print(f"  [{rel}] ({n} XP, {len(errs)} bad)")
                for xp, es in errs[:4]:
                    print(f"     XP: {xp[:150]}")
                    for e in es[:4]:
                        print(f"        !! {e}")
    print(f"\nTOTAL: {grand_xp} XPath checked, {grand_err} issues across {len(targets)} files.")
