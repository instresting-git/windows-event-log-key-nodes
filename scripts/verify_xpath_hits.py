#!/usr/bin/env python3
"""Execute every XPath in batch notes against actual lxml XML built from parsed JSONL,
modeling Windows Event Log XPath subset semantics (0x hex treated as uint64 value, no ns on System/EventData, UserData via *)."""
import sys, os, re, json, glob, html
from collections import defaultdict, Counter
from lxml import etree

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.chdir(ROOT)

manifest = json.load(open('parsed/manifest.json'))
rel_to_idx = {m['rel_path']: m['idx'] for m in manifest}


BAND_NS = etree.FunctionNamespace(None)
def _to_int(v):
    if isinstance(v, list):
        v = v[0] if v else 0
    if isinstance(v, etree._Element):
        s = (v.text or '').strip()
    else:
        s = str(v).strip()
    if s.lower().startswith('0x'):
        return int(s, 16)
    try:
        return int(s, 10)
    except Exception:
        return int(float(s)) if s else 0

def _band_fn(context, *args):
    if len(args) != 2:
        return 0
    a, b = _to_int(args[0]), _to_int(args[1])
    return 1 if (a & b) != 0 else 0
BAND_NS['band'] = _band_fn

FORBIDDEN = ['contains(', 'not(', 'starts-with(', 'starts_with(', 'ends-with(', 'endswith(',
             'local-name(', 'text(', 'last(', 'name(', 'string(', 'count(', 'normalize-space(']

def clean_xml(s):
    if isinstance(s, bool):
        return 'true' if s else 'false'
    if not isinstance(s, str):
        s = str(s)
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', s)

def norm_hex_str(v):
    if isinstance(v, str) and re.fullmatch(r'0x[0-9a-fA-F]+', v):
        return '0x' + format(int(v, 16), 'x')
    return v

def norm_xpath_hex_literals(xp):
    # Replace quoted '0x...' with canonical unpadded lowercase so string equality matches WEV uint64 semantics
    def repl(m):
        q = m.group(1)
        inner = m.group(2)
        if re.fullmatch(r'0x[0-9a-fA-F]+', inner):
            return q + '0x' + format(int(inner, 16), 'x') + q
        return m.group(0)
    return re.sub(r"(['\"])(0x[0-9a-fA-F]+)\1", lambda m: "'" + ('0x' + format(int(m.group(2), 16), 'x')) + "'", xp)

def append_kv(parent, key, val):
    if isinstance(key, str) and key.endswith('_attributes') and isinstance(val, dict):
        for ak, av in val.items():
            if av is not None and not isinstance(av, (dict, list)):
                parent.set(ak, str(av))
        return
    tag = key
    # strip namespace prefix like {Event_NS}Tag -> Tag
    if tag.startswith('{') and '}' in tag:
        tag = tag.split('}', 1)[1]
    if key == '#text':
        if val is not None:
            parent.text = clean_xml(val)
        return
    if val is None:
        etree.SubElement(parent, tag)
        return
    if isinstance(val, dict):
        el = etree.SubElement(parent, tag)
        # text first
        if '#text' in val and val['#text'] is not None:
            el.text = clean_xml(val['#text'])
        for k, v in val.items():
            if k == '#text':
                continue
            if k.endswith('_attributes') and isinstance(v, dict):
                for ak, av in v.items():
                    if av is not None:
                        el.set(ak, str(av))
            else:
                append_kv(el, k, v)
        return
    if isinstance(val, list):
        # only happens for unnamed <Data>
        for item in val:
            append_kv(parent, tag, item)
        return
    el = etree.SubElement(parent, tag)
    el.text = clean_xml(str(norm_hex_str(val)))

def build_event_xml(d):
    ev = d.get('Event') or {}
    root = etree.Element('Event')
    # EventData outer attributes
    ed_attr = ev.get('EventData_attributes')
    sys = ev.get('System') or {}
    s_el = etree.SubElement(root, 'System')
    # Preserve native order for System elements
    order = ['Provider', 'EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'TimeCreated',
             'EventRecordID', 'Correlation', 'Execution', 'Channel', 'Computer', 'User', 'Security']
    handled = set()
    for k in order:
        # find base value & attrs
        base = sys.get(k, None)
        attrs = sys.get(k + '_attributes', None)
        if k == 'Provider':
            if attrs or base is not None:
                el = etree.SubElement(s_el, 'Provider')
                if isinstance(attrs, dict):
                    for ak, av in attrs.items():
                        if av is not None: el.set(ak, str(av))
                if isinstance(base, dict):
                    for ak, av in base.items():
                        if av is not None and not isinstance(av, (dict, list)): el.set(ak, str(av))
                    if '#text' in base: el.text = str(base['#text'])
            handled.add(k)
            continue
        if k == 'EventID':
            el = etree.SubElement(s_el, 'EventID')
            if isinstance(attrs, dict):
                for ak, av in attrs.items():
                    if av is not None: el.set(ak, str(av))
            if isinstance(base, dict):
                if 'Qualifiers' in base: el.set('Qualifiers', str(base['Qualifiers']))
                btxt = base.get('#text')
                el.text = '' if btxt is None else str(btxt)
            elif base is not None:
                el.text = str(base)
            handled.add(k)
            continue
        if k in ('TimeCreated', 'Correlation', 'Execution', 'Security', 'User'):
            if attrs is not None or (isinstance(base, dict) and base):
                el = etree.SubElement(s_el, k)
                src = {}
                if isinstance(attrs, dict): src.update(attrs)
                if isinstance(base, dict):
                    for bk, bv in base.items():
                        if not isinstance(bv, (dict, list)): src[bk] = bv
                for ak, av in src.items():
                    if av is not None: el.set(ak, str(av))
            handled.add(k)
            continue
        if base is not None and not isinstance(base, dict):
            el = etree.SubElement(s_el, k)
            el.text = str(base)
        handled.add(k)

    # EventData
    if ev.get('EventData') is not None or ed_attr is not None:
        ed_el = etree.SubElement(root, 'EventData')
        if isinstance(ed_attr, dict):
            for ak, av in ed_attr.items():
                if av is not None and not isinstance(av, (dict, list)): ed_el.set(ak, str(av))
        ed = ev.get('EventData')
        if isinstance(ed, dict):
            for k, v in ed.items():
                if k.endswith('_attributes'):
                    if isinstance(v, dict):
                        for ak, av in v.items():
                            if av is not None: ed_el.set(ak, str(av))
                    continue
                if k == 'Data' and isinstance(v, dict) and '#text' in v:
                    txts = v['#text']
                    if not isinstance(txts, list): txts = [txts]
                    for t in txts:
                        d_el = etree.SubElement(ed_el, 'Data')
                        d_el.text = '' if t is None else clean_xml(str(norm_hex_str(t)))
                elif k == 'Binary':
                    b_el = etree.SubElement(ed_el, 'Binary')
                    b_el.text = '' if v is None else clean_xml(v)
                else:
                    d_el = etree.SubElement(ed_el, 'Data')
                    d_el.set('Name', k)
                    if isinstance(v, dict) and '#text' in v:
                        d_el.text = '' if v['#text'] is None else clean_xml(str(norm_hex_str(v['#text'])))
                    elif v is not None:
                        d_el.text = clean_xml(norm_hex_str(v))
    # UserData (strip namespace prefixes on inner tags so XPath */Tag works like WEV)
    ud = ev.get('UserData')
    if ud is not None:
        ud_el = etree.SubElement(root, 'UserData')
        if isinstance(ud, dict):
            for k, v in ud.items():
                if k.endswith('_attributes'): continue
                append_kv(ud_el, k, v)
    # ProcessingErrorData (WinRM 91 etc.)
    ped = ev.get('ProcessingErrorData')
    ped_attr = ev.get('ProcessingErrorData_attributes')
    if ped is not None or ped_attr is not None:
        p_el = etree.SubElement(root, 'ProcessingErrorData')
        if isinstance(ped_attr, dict):
            for ak, av in ped_attr.items():
                if av is not None and not isinstance(av, (dict, list)): p_el.set(ak, str(av))
        if isinstance(ped, dict):
            for k, v in ped.items():
                if k.endswith('_attributes'): continue
                append_kv(p_el, k, v)
    return root

_file_cache = {}
def get_events(rel):
    if rel in _file_cache:
        return _file_cache[rel]
    idx = rel_to_idx.get(rel)
    if idx is None:
        _file_cache[rel] = None
        return None
    roots = []
    bad = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')
    def sanitize(el):
        for e in el.iter():
            if e.text is not None and bad.search(e.text):
                e.text = bad.sub('', e.text)
            for k, v in list(e.attrib.items()):
                if bad.search(v):
                    e.set(k, bad.sub('', v))
    with open(f'parsed/{idx:03d}.jsonl') as f:
        for line in f:
            root = build_event_xml(json.loads(line))
            sanitize(root)
            roots.append(root)
    _file_cache[rel] = roots
    return roots

def top_level_tail(xp):
    depth = 0; in_q = None
    for i, ch in enumerate(xp):
        if in_q:
            if ch == in_q: in_q = None
            continue
        if ch in ("'", '"'): in_q = ch; continue
        if ch == '[': depth += 1
        elif ch == ']':
            depth -= 1
            if depth == 0 and xp[:1] == '*':
                return xp[i+1:].strip()
    return None

def extract_main_xpaths(sec):
    """Return list of (line_prefix_label, xpath, is_supplementary)."""
    out = []
    for line in sec.splitlines():
        # Find bullet lines containing backticked *[ or Event[
        cands = re.findall(r'`(\*\[.+?\]|Event\[.+?\])`', line)
        if not cands:
            # maybe not in backticks
            for m in re.finditer(r'(\*\[[^\n]+?\])(?:\s*$|\s*[（(]\s*實際|\s*→)', line):
                cands.append(m.group(1))
        for c in cands:
            is_supp = bool(re.search(r'(子字串|SIEM|lxml|補充|非WEV|非 WEV|不可貼入|Python)', line)) and ('contains(' in c or 'not(' in c)
            out.append((line[:90], c, is_supp))
    # deduplicate keeping order
    seen = set(); ded = []
    for item in out:
        k = (item[1], item[2])
        if k not in seen:
            seen.add(k); ded.append(item)
    return ded

def run_file(md_path):
    text = open(md_path, encoding='utf-8').read()
    secs = re.split(r'(?m)^## ', text)
    results = []
    for sec in secs[1:]:
        header_line = sec.splitlines()[0].strip()
        fm = re.match(r'^`([^`]+)`', header_line)
        rel = fm.group(1) if fm else None
        evs = get_events(rel) if rel else None
        xps = extract_main_xpaths(sec)
        for label, xp, is_supp in xps:
            info = {'md': md_path, 'file': rel, 'xpath': xp, 'supp': is_supp, 'errors': [], 'hits': None, 'total': len(evs) if evs is not None else None}
            results.append(info)
            if not xp.startswith('*['):
                info['errors'].append('prefix not *[')
            tail = top_level_tail(xp)
            if tail is None:
                info['errors'].append('unbalanced brackets')
            elif tail != '':
                info['errors'].append(f'top-level tail after *[]: {tail[:30]!r}')
            # check // outside single/double quoted literals
            bs = chr(92)
            QMASK = re.compile(r"'[^']*'|\"[^\"]*\"")
            xp_nq = QMASK.sub('', xp)
            if '//' in xp_nq:
                if not is_supp:
                    info['errors'].append('descendant //')
            if 'Level=' in xp_nq.replace(' ', ''):
                info['errors'].append('Level= filter')
            if '@Guid' in xp_nq or '@guid' in xp_nq:
                info['errors'].append('@Guid filter')
            xp_low_outside = QMASK.sub("''", xp).lower()
            for lit in re.findall(r"'([^']*)'", xp):
                dbs = lit.count(bs*2)
                allowed = 1 if lit.startswith(bs*2) else 0
                if dbs > allowed or (not lit.startswith(bs*2) and bs*2 in lit):
                    info['errors'].append(f'doubled backslash in literal (check path escaping): {lit[:45]!r}')
            for f in FORBIDDEN:
                if f in xp_low_outside:
                    if not is_supp:
                        info['errors'].append(f'forbidden {f}')
            # XML wrapper well-formedness
            xml_str = f'<QueryList><Query Id="0"><Select Path="X">{xp}</Select></Query></QueryList>'
            try:
                etree.fromstring(xml_str.encode('utf-8'))
            except Exception as e:
                info['errors'].append(f'XML wrapper parse error: {str(e)[:80]}')
            # Execute in lxml if structure sane
            try:
                # wrap query as node set on root container; WEV treats top-level bool as invalid, lxml returns bool -> check type
                xp_norm = norm_xpath_hex_literals(xp)
                if evs is not None:
                    container = etree.Element('Events')
                    for e in evs:
                        container.append(e)
                    res = container.xpath(xp_norm)
                    if isinstance(res, list):
                        info['hits'] = len(res)
                        hit_eids = Counter()
                        for r in res:
                            try:
                                eid_el = r.find('System/EventID')
                                eid = eid_el.text if eid_el is not None else '?'
                            except Exception:
                                eid = '?'
                            hit_eids[eid] += 1
                        info['hit_eids'] = dict(hit_eids.most_common(4))
                    else:
                        info['errors'].append(f'returns non-nodeset ({type(res).__name__})')
                else:
                    info['errors'].append('rel not in manifest (maybe batch summary section)')
            except Exception as e:
                info['errors'].append(f'lxml eval error: {str(e)[:100]}')
    return results

if __name__ == '__main__':
    targets = sys.argv[1:] or sorted(glob.glob('analysis/notes/batch_*.md'))
    all_res = []
    for t in targets:
        all_res.extend(run_file(t))
    out_path = 'analysis/xpath_verify_results.json'
    json.dump(all_res, open(out_path, 'w'), indent=2, ensure_ascii=False)

    for t in targets:
        rs = [r for r in all_res if r['md'] == t]
        main = [r for r in rs if not r['supp']]
        err_main = [r for r in main if r['errors']]
        zero_main = [r for r in main if r['hits'] == 0 and not r['errors']]
        zero_supp = [r for r in rs if r['supp'] and r['hits'] == 0]
        print(f"=== {t}: total {len(rs)} XP ({len(main)} main, {len(rs)-len(main)} supp) | main errors={len(err_main)} | main 0-hit={len(zero_main)} | supp 0-hit={len(zero_supp)} ===")
        for r in err_main[:12]:
            print(f"  [ERR] {r['file']}: {r['xpath'][:130]} -> {r['errors'][:2]}")
        for r in zero_main[:15]:
            print(f"  [0-HIT] {r['file']} (total {r['total']}): {r['xpath'][:150]}")
    tot_main = sum(1 for r in all_res if not r['supp'])
    tot_err = sum(1 for r in all_res if not r['supp'] and r['errors'])
    tot_zero = sum(1 for r in all_res if not r['supp'] and r['hits'] == 0 and not r['errors'])
    print(f"\nGRAND TOTAL (main): {tot_main} XPath, errors={tot_err}, 0-hit={tot_zero}. Saved {out_path}")
