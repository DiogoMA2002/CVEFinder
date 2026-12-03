"""Cisco PSIRT advisory discovery and conservative CSAF applicability checks."""
import argparse
import logging
import csv
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
INPUT = ROOT / 'cisco_inventory.csv'
HTML_FALLBACK = os.getenv('CISCO_HTML_FALLBACK','1') != '0'
OUTPUT = ROOT / 'cve_results.csv'
CACHE = ROOT / 'cisco_cve_cache.json'
TTL = 24 * 3600
BASE = 'https://apix.cisco.com/security/advisories/v2'
TOKEN_URL = 'https://id.cisco.com/oauth2/default/v1/token'
PAGE_SIZE = 100
FIELDS = ['id','hostname','model','firmware','product_family','mapping_status',
          'advisory_id','cve','title','severity','cvss_score','published',
          'last_updated','fixed_version','vulnerability_status','scan_status',
          'match_reason','query_errors','advisory_url','csaf_url',
          'reason_code','affected_range','affected_version_min','affected_version_max',
          'affected_version_max_inclusive','fix_available','remediation','workaround',
          'evidence_source','evidence_detail','confidence','remediation_source','remediation_type','software_status','hardware_status','configuration_status','configuration_requirements','software_evidence','hardware_evidence','fixed_version_scope','planned_fixed_version']


def as_list(value):
    return value if isinstance(value, list) else [value] if value else []


class Client:
    def __init__(self):
        self.session = requests.Session()
        self.session.mount('https://', HTTPAdapter(max_retries=Retry(
            total=4, backoff_factor=2, status_forcelist=[429,500,502,503,504],
            allowed_methods={'GET'}, respect_retry_after_header=True)))
        self.token = None
        self.expiry = 0
        self.last_call = 0
        try:
            self.cache = json.loads(CACHE.read_text(encoding='utf-8'))
            if not isinstance(self.cache, dict):
                self.cache = {}
        except (OSError, ValueError):
            self.cache = {}

    def cached(self, key, fetch):
        entry = self.cache.get(key, {})
        if isinstance(entry, dict) and time.time() - entry.get('time', 0) < TTL and 'data' in entry:
            return entry['data']
        data = fetch()
        self.cache[key] = {'time': time.time(), 'data': data}
        tmp = CACHE.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.cache, ensure_ascii=False), encoding='utf-8')
        tmp.replace(CACHE)
        return data

    def authenticate(self):
        cid, secret = os.getenv('CISCO_CLIENT_ID'), os.getenv('CISCO_CLIENT_SECRET')
        if not cid or not secret:
            raise RuntimeError('Credenciais CISCO_CLIENT_ID/CISCO_CLIENT_SECRET em falta')
        r = self.session.post(TOKEN_URL, auth=(cid, secret),
                              data={'grant_type':'client_credentials'}, timeout=30)
        r.raise_for_status()
        data = r.json()
        self.token = data['access_token']
        self.expiry = time.time() + max(0, int(data.get('expires_in',3600))-60)

    def api_get(self, path, params):
        for attempt in range(2):
            if not self.token or time.time() >= self.expiry:
                self.authenticate()
            time.sleep(max(0, 2.1 - (time.monotonic() - self.last_call)))
            self.last_call = time.monotonic()
            r = self.session.get(BASE + path, params=params, timeout=90,
                                 headers={'Authorization':f'Bearer {self.token}', 'Accept':'application/json'},
                                 allow_redirects=False)
            if r.status_code == 401 and attempt == 0:
                self.token = None
                continue
            try:
                data = r.json()
            except ValueError:
                r.raise_for_status()
                raise RuntimeError('Resposta da API não é JSON')
            if not isinstance(data, dict):
                raise RuntimeError('Formato inesperado da API')
            if data.get('errorCode'):
                raise RuntimeError(str(data['errorCode']) + ': ' + str(data.get('errorMessage','')))
            if r.status_code != 200:
                raise RuntimeError(f'HTTP {r.status_code}')
            return data
        raise RuntimeError('Falha de autenticação')

    def search(self, path, params):
        key = 'query:' + json.dumps([path,params], sort_keys=True)
        def fetch():
            results, seen = [], set()
            for page in range(1,101):
                data = self.api_get(path, dict(params, summaryDetails='true',
                    productNames='true', pageIndex=page, pageSize=PAGE_SIZE))
                batch = data.get('advisories')
                if not isinstance(batch,list):
                    raise RuntimeError('Campo advisories ausente ou inválido')
                for advisory in batch:
                    if not isinstance(advisory,dict) or not advisory.get('advisoryId'):
                        raise RuntimeError('Advisory sem identificador')
                    aid = advisory['advisoryId']
                    if aid in seen:
                        raise RuntimeError('Paginação devolveu advisory repetido')
                    seen.add(aid)
                    results.append(advisory)
                paging = data.get('paging')
                if isinstance(paging,dict) and 'next' in paging:
                    if paging['next'] in (None,'','NA'):
                        return results
                    if not batch:
                        raise RuntimeError('Página vazia com continuação')
                elif len(batch) < PAGE_SIZE:
                    return results
            raise RuntimeError('Limite de paginação atingido; pesquisa incompleta')
        return self.cached(key, fetch)

    def csaf(self, url):
        def fetch():
            p = urlparse(url)
            if p.scheme != 'https' or not p.hostname or not (p.hostname == 'cisco.com' or p.hostname.endswith('.cisco.com')) or p.username or p.password:
                raise RuntimeError('URL CSAF não pertence à Cisco')
            # Never send the OAuth token to CSAF document URLs.
            r = self.session.get(url, timeout=60, headers={'Accept':'application/json'})
            r.raise_for_status()
            doc = r.json()
            if not isinstance(doc,dict) or not isinstance(doc.get('vulnerabilities'),list):
                raise RuntimeError('Documento CSAF inválido')
            return doc
        return self.cached('csaf:' + url, fetch)


    def html_sections(self, url):
        for prefix in ('html-sections-v3:', 'html-sections-v1:'):
            entry = self.cache.get(prefix+url,{})
            data = entry.get('data',{})
            if time.time()-entry.get('time',0)<TTL and any(data.get(k) for k in ('summary','vulnerable products','fixed software')):
                logging.debug('HTML cache hit %s',prefix+url)
                return data
        def fetch():
            p = urlparse(url)
            if p.scheme != 'https' or not p.hostname or not (p.hostname == 'cisco.com' or p.hostname.endswith('.cisco.com')) or p.username or p.password:
                raise RuntimeError('URL advisory não pertence à Cisco')
            r = self.session.get(url, timeout=60, headers={'Accept':'text/html'}, allow_redirects=False)
            if r.status_code != 200:
                raise RuntimeError(f'Advisory HTML HTTP {r.status_code}')
            parsed = parse_html(r.text)
            logging.debug('HTML HTTP %s bytes=%d sections=%s tables=%d',r.status_code,len(r.content),list(parsed),len(parsed.get('_tables',[])))
            if not any(parsed.get(k) for k in ('summary','vulnerable products','fixed software')):
                raise RuntimeError('HTML sem secoes reconhecidas; resposta nao guardada')
            return parsed
        return self.cached('html-sections-v31:'+url,fetch)


def queries(row):
    if row['query_method'] == 'os_version':
        os_type = row['os_type'].lower()
        if os_type not in {'ios','iosxe','nxos','aci','asa','ftd','fmc','fxos'} or not row['firmware']:
            raise ValueError('OS ou firmware inválido')
        return [(f'/OSType/{os_type}', {'version':row['firmware']})]
    if row['query_method'] == 'product':
        names = dict.fromkeys(row[k].strip() for k in ('cisco_product_name','cisco_product_name_alt') if row.get(k,'').strip())
        if names:
            return [('/product',{'product':n}) for n in names]
    raise ValueError('Mapping em falta ou método desconhecido')


def exact_token(text, token):
    return bool(token and re.search(r'(?<![\w.\-])'+re.escape(token)+r'(?![\w.\-])', text, re.I))


# Only compare dotted numeric versions; IOS release trains are not ordered here.
def numeric_version(value):
    if re.fullmatch(r'\d+(?:\.\d+){1,5}', str(value).strip()):
        parts = tuple(map(int, str(value).strip().split('.')))
        return parts + (0,) * (6-len(parts))
    return None


FAMILY_PATTERNS = {
    'SG200': r'\b(?:Cisco\s+)?Small Business 200 Series Smart Switch(?:es)?\b',
    'SG220': r'\b(?:Cisco\s+)?Small Business 220 Series Smart Plus Switch(?:es)?\b',
    'SG300': r'\b(?:Cisco\s+)?Small Business 300 Series Managed Switch(?:es)?\b',
    'SG350': r'\b(?:Cisco\s+)?(?:Small Business )?350 Series Managed Switch(?:es)?\b',
    'SG350X': r'\b(?:Cisco\s+)?(?:Small Business )?350X Series (?:Stackable )?Managed Switch(?:es)?\b',
    'SG500': r'\b(?:Cisco\s+)?Small Business 500 Series (?:Stackable )?Managed Switch(?:es)?\b',
    'CBS350': r'\bCisco Business 350 Series (?:Managed )?Switch(?:es)?\b',
}


def identity_matches(row, text):
    if exact_token(text, row['model']):
        return True
    if re.search(r'\b(?:SG|SF|CBS)\d{3}X?-[A-Z0-9-]+\b', text, re.I):
        return False
    family = row.get('product_family','')
    pattern = FAMILY_PATTERNS.get(family)
    if family=='SG350' and re.search(r'(?<!Small )\bBusiness 350 Series',text,re.I) and not re.search(r'\bSmall Business 350 Series|\bSG350\b',text,re.I):
        return False
    if pattern and re.search(pattern,text,re.I):
        return True
    if family in FAMILY_PATTERNS and exact_token(text,family):
        return True
    # Bare series names are ambiguous for 350 versus Business 350.
    if family == 'CBS350':
        return bool(re.search(r'\b(?:Cisco )?Business 350 Series\b',text,re.I) and not re.search(r'Small Business',text,re.I))
    if family.startswith('SG'):
        return bool(re.search(r'\b(?:Cisco )?Small Business '+re.escape(family[2:])+r' Series\b',text,re.I))
    return False


def parse_html(html):
    soup = BeautifulSoup(html,'html.parser')
    sections, tables = {}, []
    current, context = '', ''
    names = {'summary','vulnerable products','products confirmed not vulnerable','fixed software','workarounds'}
    for el in soup.find_all(['h1','h2','h3','h4','h5','p','li','table','div']):
        if el.find_parent('table'):
            continue
        text = ' '.join(el.stripped_strings)
        if el.name=='div' and text.lower().strip() not in names | {'affected products','fixed releases'}: continue
        if el.name.startswith('h') or el.name=='div':
            heading = text.lower().strip()
            if heading in names:
                current,context = heading,''
            elif heading in {'affected products','fixed releases'}:
                context = heading
            elif current == 'fixed software' and 'series' in heading:
                context = text
            elif el.name in {'h1','h2'}:
                current,context = '', ''
            continue
        if current not in names:
            continue
        if el.name == 'table':
            if current in {'fixed software','vulnerable products'}:
                rows = [[' '.join(c.stripped_strings) for c in tr.find_all(['th','td'],recursive=False)] for tr in el.find_all('tr')]
                tables.append({'context':context,'section':current,'rows':rows})
            continue
        if el.find(['p','li']):
            continue
        if text:
            sections.setdefault(current,[]).append(text)
            if current == 'fixed software' and re.search(r'fixed this vulnerability in the following software releases',text,re.I):
                context='fixed releases'
            if current == 'fixed software' and 'series' in text.lower() and len(text)<350 and not re.search(r'\b(?:will|released|advised|download|updates)\b',text,re.I):
                context = text
    sections['_tables'] = tables
    return sections


def recover_release_tables(sections):
    """Recover flattened Cisco release tables with explicit headers and scoped rows."""
    result = dict(sections or {})
    tables = list(result.get('_tables', []))
    for section in ('vulnerable products', 'fixed software'):
        lines = result.get(section, [])
        if not isinstance(lines, list):
            continue
        active = False
        rows = []
        for line in lines:
            line = ' '.join(str(line).split())
            if re.fullmatch(r'Cisco Software Release Cisco Switches', line, re.I):
                active = True
                rows = [['Cisco Software Release', 'Cisco Switches']]
                continue
            if not active:
                continue
            match = re.fullmatch(r'((?:Prior to |Before |Earlier than )?\d+(?:\.\d+){1,5})\s+(.+)', line, re.I)
            if match and re.search(r'\bSeries\b.*\bSwitches\b', match[2], re.I):
                value, scope = match.groups()
                if section == 'fixed software' and numeric_version(value) is None:
                    active = False
                elif section == 'vulnerable products' and not bounds(value):
                    active = False
                else:
                    rows.append([value, scope]); continue
            active = False
            if len(rows)>1:
                tables.append({'section':section,'context':'fixed releases' if section=='fixed software' else '', 'rows':rows})
            rows=[]
        if len(rows)>1:
            tables.append({'section':section,'context':'fixed releases' if section=='fixed software' else '', 'rows':rows})
    result['_tables'] = tables
    return result


def note_sections(doc):
    sections = {}
    for note in (doc or {}).get('document',{}).get('notes',[]):
        title = str(note.get('title','')).strip().lower()
        if title not in {'summary','vulnerable products','products confirmed not vulnerable','fixed software','workarounds'}:
            continue
        text = str(note.get('text',''))
        lines = [x.strip() for x in text.splitlines() if x.strip()]
        # Cisco flattens the release table into lines, sometimes with the next
        # release appended to the previous product. Require the exact header.
        header = re.search(r'Cisco Software Release\s+Cisco Switches',text,re.I)
        if header and title in {'vulnerable products','fixed software'}:
            tail = text[header.end():]
            tail = re.split(r'Customers can download|Choose one of the following',tail,maxsplit=1,flags=re.I)[0]
            flat = ' '.join(tail.split())
            pattern = r'(?<![\w.])((?:Prior to |Before |Earlier than )?\d+(?:\.\d+){1,5})\s+(?=(?:Cisco )?(?:Small Business )?\d{3}X? Series)'
            hits = list(re.finditer(pattern,flat,re.I))
            if hits and not flat[:hits[0].start()].strip():
                rows=[]
                for i,m in enumerate(hits):
                    scope=flat[m.end():hits[i+1].start() if i+1<len(hits) else len(flat)].strip()
                    if not re.fullmatch(r'(?:(?:Cisco )?(?:Small Business )?\d{3}X? Series (?:Smart(?: Plus)?|(?:Stackable )?Managed) Switches\s*)+',scope,re.I):
                        rows=[]; break
                    rows.append(m[1]+' '+scope)
                if rows:
                    lines += ['Cisco Software Release Cisco Switches']+rows
        sections.setdefault(title,[]).extend(lines)
    return recover_release_tables(sections)


def version_range(text):
    v = r'(\d+(?:\.\d+){1,5})'
    patterns = [(r'\b'+v+r'\s+(?:and|or)\s+(?:prior|earlier|below)\b', '<='),
                (r'\b(?:prior to|earlier than|before)\s+'+v+r'\b', '<'),
                (r'\b'+v+r'\s+(?:and|or)\s+later\b', '>='),
                (r'\b(?:later than|after)\s+'+v+r'\b', '>')]
    found = [(op,m.group(1)) for pattern,op in patterns for m in re.finditer(pattern,text,re.I)]
    return found[0] if len(found)==1 else None


def bounds(text):
    v = r'(\d+(?:\.\d+){1,5})'
    m = re.fullmatch(v+r'\s+(?:through|to)\s+'+v,text.strip(),re.I)
    if m: return [('>=',m[1]),('<=',m[2])]
    one = version_range(text)
    return [one] if one else []


def table_matches(row, sections):
    for table in sections.get('_tables',[]):
        rows = table.get('rows',[])
        if not rows or table.get('section')!='fixed software': continue
        headers = [x.lower() for x in rows[0]]
        fixed = [i for i,h in enumerate(headers) if 'first fixed' in h or 'fixed release' in h]
        if not fixed and table.get('context')=='fixed releases':
            fixed=[i for i,h in enumerate(headers) if 'software release' in h or 'firmware release' in h]
        if len(fixed)!=1: continue
        idx = fixed[0]
        product_cols = [i for i,h in enumerate(headers) if ('product' in h or 'series' in h or 'switches' in h) and 'release' not in h]
        for cells in rows[1:]:
            if len(cells)!=len(headers): continue
            scope = ' '.join(cells[i] for i in product_cols) if product_cols else table.get('context','')+' '+headers[0]
            if not identity_matches(row,scope): continue
            value = cells[idx].strip()
            if numeric_version(value) is None: continue
            release_cols = [i for i,h in enumerate(headers) if i!=idx and i not in product_cols and ('release' in h or 'version' in h)]
            interval = bounds(cells[release_cols[0]]) if len(release_cols)==1 else []
            yield value, interval, scope+' | '+' | '.join(cells)


def affected_table_matches(row, sections):
    for table in sections.get('_tables',[]):
        if table.get('section')!='vulnerable products': continue
        rows=table.get('rows',[])
        if not rows: continue
        headers=[h.lower() for h in rows[0]]
        versions=[i for i,h in enumerate(headers) if 'release' in h or 'version' in h]
        products=[i for i,h in enumerate(headers) if ('switches' in h or 'product' in h) and i not in versions]
        if len(versions)!=1 or len(products)!=1: continue
        for cells in rows[1:]:
            if len(cells)!=len(headers) or not identity_matches(row,cells[products[0]]): continue
            interval=bounds(cells[versions[0]])
            yield interval, ' | '.join(cells)


def compare_bound(firmware, op, bound):
    a,b = numeric_version(firmware),numeric_version(bound)
    if a is None or b is None:
        return None
    return {'<':a<b,'<=':a<=b,'>':a>b,'>=':a>=b,'=':a==b}[op]


def structured_range(value, firmware):
    # Support only simple intdot intersections, not unions or other schemes.
    if not value.startswith('vers:intdot/'):
        return None
    terms = value.split('/',1)[1].split('|')
    if len(terms)>2:
        return None
    tests = []
    ops = []
    for term in terms:
        m = re.fullmatch(r'(<=|>=|<|>|=)?(\d+(?:\.\d+){1,5})',term)
        if not m:
            return None
        op = m.group(1) or '='
        ops.append(op)
        tests.append(compare_bound(firmware,op,m.group(2)))
    if len(ops)==2 and not (any(o in ('>','>=') for o in ops) and any(o in ('<','<=') for o in ops)):
        return None
    return all(tests) if None not in tests else None


def product_records(tree):
    records = {}
    def walk(branches, ancestors, versions, ranges):
        for branch in branches:
            name = str(branch.get('name',''))
            category = branch.get('category')
            names = ancestors + [name]
            vs = versions + ([name] if category=='product_version' else [])
            rs = ranges + ([name] if category=='product_version_range' else [])
            product = branch.get('product',{})
            if product.get('product_id'):
                records[product['product_id']] = (' '.join(names+[str(product.get('name',''))]),vs,rs)
            walk(branch.get('branches',[]),names,vs,rs)
    walk(tree.get('branches',[]),[],[],[])
    for p in tree.get('full_product_names',[]):
        if p.get('product_id'):
            records.setdefault(p['product_id'],(str(p.get('name','')),[],[]))
    # Resolve only direct installed_on relationships; other dependency types remain unknown.
    for rel in tree.get('relationships',[]):
        if rel.get('category') != 'installed_on': continue
        full = rel.get('full_product_name',{})
        a = records.get(rel.get('product_reference'))
        b = records.get(rel.get('relates_to_product_reference'))
        if a and b and full.get('product_id') and not b[1] and not b[2]:
            records[full['product_id']] = (b[0]+' '+a[0],a[1],a[2])
    return records


def notes_text(doc, title):
    return '\n'.join(str(n.get('text','')) for n in (doc or {}).get('document',{}).get('notes',[]) if str(n.get('title','')).strip().casefold()==title.casefold())


def scoped_family(row, text):
    # Exact family labels from Cisco prose, not generic Small Business umbrella.
    family=row.get('product_family','')
    if identity_matches(row,text): return True
    if family=='CBS350':
        return bool(re.search(r'(?<!Small )\bBusiness 350 Series (?:Managed )?Switch(?:es)?\b',text,re.I))
    if family.startswith('SG'):
        return bool(re.search(r'(?<!Business )\b'+re.escape(family[2:])+r' Series (?:Smart(?: Plus)? |(?:Stackable )?Managed )?Switch(?:es)?\b',text,re.I)) or (family=='SG220' and bool(re.search(r'\b(?:Cisco )?(?:Small Business )?220 Series (?:Smart(?: Plus)? )?Switch(?:es)?\b',text,re.I)))
    return False


def explicit_list(text):
    # Consume only consecutive standalone product lines after a colon.
    lines=[]
    for line in text.splitlines():
        line=line.strip()
        if not line:
            if lines: break
            continue
        if not re.fullmatch(r'(?:Cisco )?(?:Small Business |Business )?\d{3}X? Series (?:Smart(?: Plus)? |(?:Stackable )?Managed )?Switch(?:es)?',line,re.I): break
        lines.append(line)
    return lines


def ios_evidence(row, doc, cve, advisory):
    fw=row['firmware']; ids=set()
    def walk(branches, family=''):
        for b in branches:
            f=b.get('name','') if b.get('category')=='product_family' else family
            p=b.get('product',{})
            if f.strip().casefold() in {'ios','cisco ios','cisco ios software'} and p.get('name','').strip().casefold()==fw.casefold() and p.get('product_id'):
                ids.add(p['product_id'])
            walk(b.get('branches',[]),f)
    walk((doc or {}).get('product_tree',{}).get('branches',[]))
    states=set()
    for v in (doc or {}).get('vulnerabilities',[]):
        if v.get('cve','').upper()==cve.upper():
            states.update(k for k,values in v.get('product_status',{}).items() if ids.intersection(values))
    if states=={'known_affected'}: return 'AFFECTED','CSAF exact IOS release '+fw
    if states and states <= {'known_not_affected','fixed','first_fixed'}: return 'NOT_AFFECTED','CSAF exact IOS release '+fw
    if states: return 'UNKNOWN','Conflicting or unresolved CSAF states: '+', '.join(sorted(states))
    if fw in as_list(advisory.get('iosRelease')) and cve in cve_ids(advisory,None): return 'CANDIDATE','Cisco Software Checker returned advisory for '+fw+'; CVE-specific status not established'
    return 'UNKNOWN',''


def enrich32(row,doc,cve,advisory,out):
    vp=notes_text(doc,'Vulnerable Products'); fs=notes_text(doc,'Fixed Software'); nn=notes_text(doc,'Products Confirmed Not Vulnerable')
    single=bool(cve and len(cve_ids(advisory,doc))==1)
    out.update(software_status='UNKNOWN',hardware_status='UNKNOWN',configuration_status='UNKNOWN',configuration_requirements='',software_evidence='',hardware_evidence='',fixed_version_scope='PRODUCT_CANDIDATE' if out.get('fixed_version') else '',planned_fixed_version='')
    if out['vulnerability_status'] in {'VULNERABLE','NOT_AFFECTED'}:
        out['software_status']='AFFECTED' if out['vulnerability_status']=='VULNERABLE' else 'NOT_AFFECTED'
        out['hardware_status']='MATCHED'
    if row.get('query_method')=='os_version' and row.get('os_type','').lower()=='ios':
        st,ev=ios_evidence(row,doc,cve,advisory); out.update(software_status=st,software_evidence=ev)
        out['fixed_version_scope']='SOFTWARE_RELEASE_CANDIDATE' if out.get('fixed_version') else ''
        # Hardware scope from explicit Catalyst list only; do not infer from OS.
        if single and 'only products listed' in nn.lower() and re.search(r'following Cisco (?:products|devices)',vp,re.I):
            lines=[l.strip() for l in vp.splitlines() if l.strip().startswith(('Catalyst ','Cisco Catalyst '))]
            if lines and all(re.fullmatch(r'(?:Cisco )?Catalyst [A-Za-z0-9 -]+',l) for l in lines):
                fam=row.get('product_family','').replace('WS-C','')
                if any(re.search(r'\b'+re.escape(fam)+r'\b',l,re.I) for l in lines):
                    out.update(hardware_status='MATCHED',hardware_evidence=' | '.join(lines))
                elif all(re.search(r'Catalyst \d{4}',l) for l in lines):
                    # No automatic exclusion: other hardware may be listed elsewhere.
                    out.update(hardware_status='REVIEW_EXCLUDED_FROM_LIST',hardware_evidence=' | '.join(lines))
        if st=='AFFECTED' and out['vulnerability_status']=='POTENTIALLY_VULNERABLE':
            out.update(reason_code='IOS_RELEASE_AFFECTED_HARDWARE_REVIEW',match_reason='Versão IOS afetada no CSAF; âmbito do hardware e configuração por validar',confidence='MEDIUM')
        if st=='AFFECTED' and out['hardware_status']=='MATCHED' and 'regardless of device configuration' in vp.lower() and single:
            out.update(vulnerability_status='VULNERABLE',reason_code='IOS_RELEASE_AND_HARDWARE_MATCH',configuration_status='NOT_REQUIRED',evidence_source='Cisco CSAF',evidence_detail=ev+' | '+out['hardware_evidence'],confidence='HIGH',match_reason='Versão IOS e família de hardware afetadas; advisory indica independência da configuração')
    # Scoped prose: explicit version followed by standalone product list.
    if single and row.get('query_method')=='product':
        hits=[]; fixes=[]; planned=[]
        for m in re.finditer(r'(?im)^.*?following Cisco products if they are running (?:a )?firmware (?:release |version[s]? )?(?:earlier than|prior to|before) (\d+(?:\.\d+){1,5}):[ \t]*\r?\n',vp):
            ls=explicit_list(vp[m.end():]);
            if any(scoped_family(row,l) for l in ls): hits.append(('<',m[1],m[0].strip()+' '+ ' | '.join(ls)))
        for m in re.finditer(r'(?im)^.*?following Cisco products if they are running firmware Release (\d+(?:\.\d+){1,5}) or earlier:[ \t]*\r?\n',vp):
            ls=explicit_list(vp[m.end():]);
            if any(scoped_family(row,l) for l in ls): hits.append(('<=',m[1],m[0].strip()+' '+ ' | '.join(ls)))
        for m in re.finditer(r'(?im)^([^\n]*?(?:fixed this vulnerability in|contained the fix for this vulnerability|expected to fix this vulnerability)[^\n]*?for the following Cisco products):[ \t]*\r?\n',fs):
            ls=explicit_list(fs[m.end():]); versions=re.findall(r'\b\d+(?:\.\d+){1,5}\b',m[1])
            if len(versions)==1 and any(scoped_family(row,l) for l in ls):
                (planned if 'expected to fix' in m[1].lower() else fixes).append(versions[0])
        for line in fs.splitlines():
            if scoped_family(row,line) and re.search(r'fixed this vulnerability in|contained the fix for this vulnerability',line,re.I) and not re.search(r'expected|scheduled|will fix',line,re.I):
                vs=re.findall(r'\b\d+(?:\.\d+){1,5}\b',line)
                if len(vs)==1: fixes.append(vs[0])
        # Require explicit per-product list and complete scope for negative findings.
        if len(hits)==1 and out['vulnerability_status']=='POTENTIALLY_VULNERABLE' and out['reason_code'] not in {'CONFLICTING_PRODUCT_STATUS','UNDER_INVESTIGATION'}:
            op,v,ev=hits[0]; match=compare_bound(row['firmware'],op,v)
            out.update(affected_range=op+' '+v,affected_version_max=v,affected_version_max_inclusive=str(op=='<='),hardware_status='MATCHED',hardware_evidence=ev,software_evidence=ev)
            if match is True or (match is False and 'only products listed' in nn.lower() and v in fixes):
                out.update(vulnerability_status='VULNERABLE' if match else 'NOT_AFFECTED',software_status='AFFECTED' if match else 'NOT_AFFECTED',reason_code='VERSION_IN_AFFECTED_RANGE' if match else 'VERSION_OUTSIDE_AFFECTED_RANGE',confidence='MEDIUM',evidence_source='Cisco CSAF document.notes',evidence_detail=ev,match_reason='Intervalo explícito e família identificados; configuração por rever' if match else 'Fora do intervalo explícito e correção documentada')
        if fixes:
            existing=set(out['fixed_version'].split(' | '))-{''}; combined=existing|set(fixes)
            out.update(fixed_version=' | '.join(sorted(combined)),fix_available='CONFLICTING' if out['fix_available'] in {'NO','CONFLICTING'} else 'YES',fixed_version_scope='PRODUCT_CANDIDATE',remediation_source=' | '.join(filter(None,[out['remediation_source'],'Cisco CSAF fixed release prose'])))
        out['planned_fixed_version']=' | '.join(sorted(set(planned)))
    # CBS350: distinguish explicit hardware family in prose from generic catalog mapping.
    if row.get('product_family')=='CBS350' and scoped_family(row,vp):
        out.update(hardware_status='MATCHED',hardware_evidence='Cisco Business 350 Series explicitly named in Vulnerable Products')
        if out['reason_code']=='PRODUCT_MAPPING_UNRESOLVED':
            out.update(reason_code='PRODUCT_FAMILY_MATCH_ONLY',match_reason='Família CBS350 explicitamente identificada; firmware/CVE por validar')
    if single:
        conditions=[]
        for line in vp.splitlines():
            if re.search(r'\b(?:with|when|if|only|requires?)\b.*\b(?:enabled|configured|configuration|active)\b',line,re.I) and len(line)<1200:
                conditions.append(line.strip())
        if conditions:
            out['configuration_requirements']=' | '.join(dict.fromkeys(conditions))
            if out['configuration_status']!='NOT_REQUIRED': out['configuration_status']='REVIEW_REQUIRED'
    if out['vulnerability_status']=='NOT_AFFECTED': out['remediation_type']='NO_ACTION_REQUIRED'
    elif out['fix_available']=='YES' and out['fixed_version'] and out['fixed_version_scope']!='SOFTWARE_RELEASE_CANDIDATE': out['remediation_type']='FIRMWARE_UPDATE'
    else: out['remediation_type']='NO_FIX_AVAILABLE' if out['fix_available']=='NO' else 'MANUAL_REVIEW'
    return out


def assess(row, doc, cve, advisory, sections=None, csaf_error='', *, emit_debug=True):
    source_label = 'Cisco Advisory HTML'
    notes = note_sections(doc)
    if notes.get('_tables'):
        sections = notes
        source_label = 'Cisco CSAF document.notes'
    elif sections:
        sections = recover_release_tables(sections)
        if notes.get('products confirmed not vulnerable') and not sections.get('products confirmed not vulnerable'):
            sections['products confirmed not vulnerable'] = notes['products confirmed not vulnerable']
    elif notes:
        sections = notes
        source_label = 'Cisco CSAF document.notes'
    out = dict(vulnerability_status='POTENTIALLY_VULNERABLE', reason_code='CSAF_UNAVAILABLE',
               match_reason='CSAF indisponível ou sem informação utilizável', fixed_version='',
               affected_range='', affected_version_min='', affected_version_max='',
               affected_version_max_inclusive='', fix_available='UNKNOWN', remediation='', workaround='',
               evidence_source='', evidence_detail='', confidence='LOW', remediation_source='')
    states, fixes, evidence, ranges, remedies, workarounds = set(),set(),[],set(),[],[]
    family_seen = False
    exact_seen = False
    fix_sources = set()
    unavailable = False
    for vuln in (doc or {}).get('vulnerabilities',[]):
        if not cve or vuln.get('cve','').upper()!=cve.upper():
            continue
        records = product_records(doc.get('product_tree',{}))
        statuses = vuln.get('product_status',{})
        applicable_ids = set()
        for state, ids in statuses.items():
            for pid in ids:
                name, vs, rs = records.get(pid,('',[],[]))
                if not identity_matches(row,name):
                    continue
                family_seen = True
                exact = (row['firmware'] in vs if len(vs)==1 else (not vs and exact_token(name,row['firmware']) and len(re.findall(r'(?<![\w.])\d+(?:\.\d+)+(?:\(\d+\)[A-Za-z0-9]*)?(?![\w.])',name))==1 and not version_range(name))) and not rs
                matched_range = len(rs)==1 and structured_range(rs[0],row['firmware']) is True
                if exact or matched_range:
                    applicable_ids.add(pid)
                    if state in {'known_affected','known_not_affected','fixed','first_fixed','under_investigation'}:
                        states.add(state)
                        evidence.append(f'{state}: {name}')
                        exact_seen |= exact
                        if matched_range:
                            ranges.update(rs)
                if state in {'first_fixed','fixed'} and not rs:
                    candidates = vs or re.findall(r'(?<![\w.])\d+(?:\.\d+){1,5}(?![\w.])',name)
                    if len(candidates)==1:
                        fixes.add(candidates[0]); fix_sources.add('CSAF '+state)
        groups = {g.get('group_id'):set(g.get('product_ids',[])) for g in doc.get('product_tree',{}).get('product_groups',[])}
        for rem in vuln.get('remediations',[]):
            ids = set(rem.get('product_ids',[]))
            for gid in rem.get('group_ids',[]):
                ids.update(groups.get(gid,set()))
            if not ids.intersection(applicable_ids):
                continue
            detail = str(rem.get('details','')).strip()
            category = rem.get('category')
            if category=='vendor_fix':
                fix_sources.add('CSAF remediation'); out['fix_available']='YES'
                if detail: remedies.append(detail)
            elif category in {'workaround','mitigation'} and detail:
                workarounds.append(detail)
            elif category in {'none_available','no_fix_planned'}:
                unavailable = True
                if detail: remedies.append(detail)
    if doc:
        out.update(reason_code='VERSION_DATA_MISSING' if family_seen else 'PRODUCT_MAPPING_UNRESOLVED',
                   match_reason='Família identificada, sem versão aplicável' if family_seen else 'Produto não identificado inequivocamente no CSAF')
    if states:
        out.update(evidence_source='CSAF', evidence_detail=' | '.join(evidence), confidence='HIGH')
        if states=={'known_affected'}:
            out.update(vulnerability_status='VULNERABLE',reason_code='EXACT_VERSION_MATCH' if exact_seen else 'VERSION_IN_AFFECTED_RANGE', match_reason='CSAF identifica produto e versão como afetados; condições de exploração por rever')
        elif states <= {'known_not_affected','fixed','first_fixed'}:
            out.update(vulnerability_status='NOT_AFFECTED',reason_code='EXPLICIT_NOT_AFFECTED',match_reason='CSAF identifica versão como não afetada ou corrigida')
        else:
            out.update(reason_code='CONFLICTING_PRODUCT_STATUS' if len(states)>1 else 'UNDER_INVESTIGATION',match_reason='Estados CSAF contraditórios ou em investigação',confidence='LOW')
    # firstFixed from software checker is query-specific, not a universal product fix.
    if row.get('query_method')=='os_version':
        for value in as_list(advisory.get('firstFixed')):
            if isinstance(value,str) and re.fullmatch(r'\d[\w.()/-]*',value.strip()) and len(cve_ids(advisory,doc))==1:
                fixes.add(value.strip()); fix_sources.add('Cisco API firstFixed (software query)')
    # HTML fallback: only one CVE, explicit matching product on the same list item,
    # and no contradictory or unresolved CSAF status. Never clear from generic text.
    if sections:
        vulnerable = sections.get('vulnerable products',[])
        matched = [line for line in vulnerable if identity_matches(row,line)]
        bounded = [(line,version_range(line)) for line in matched]
        if (not states and len(matched)==1 and bounded[0][1] and
            len(cve_ids(advisory,doc))==1 and cve and row.get('mapping_status')!='candidate_generic'):
            line,(op,bound) = bounded[0]
            hit = compare_bound(row['firmware'],op,bound)
            ranges.add(f'{op} {bound}')
            if op in ('<','<='):
                out.update(affected_version_max=bound,affected_version_max_inclusive=str(op=='<='))
            elif op in ('>','>='):
                out['affected_version_min']=bound
            if hit is True:
                out.update(vulnerability_status='VULNERABLE',reason_code='VERSION_IN_AFFECTED_RANGE',match_reason='Firmware dentro do intervalo explícito do advisory',confidence='MEDIUM',evidence_source='Cisco Advisory HTML',evidence_detail=line)
            elif hit is False:
                # Outside one range is not sufficient for a global exclusion.
                # Require the advisory to explicitly introduce an exhaustive list,
                # with every other item identifying a distinct known family.
                others=[s for s in vulnerable if s!=line]
                intro=any(re.search(r'\bfollowing\b.*\b(?:are vulnerable|are affected)\b',s,re.I) for s in others)
                allowed=all(re.search(r'\bfollowing\b.*\b(?:are vulnerable|are affected)\b',s,re.I) or (version_range(s) and any(re.search(p,s,re.I) for k,p in FAMILY_PATTERNS.items() if k!=row.get('product_family'))) for s in others)
                if intro and allowed and not csaf_error and not family_seen:
                    out.update(vulnerability_status='NOT_AFFECTED',reason_code='VERSION_OUTSIDE_AFFECTED_RANGE',match_reason='Firmware fora do intervalo explícito da lista de produtos vulneráveis',confidence='MEDIUM',evidence_source='Cisco Advisory HTML',evidence_detail=line)
                else:
                    out.update(reason_code='OUTSIDE_ONE_RANGE_REVIEW_REQUIRED',match_reason='Firmware fora de um intervalo identificado; cobertura total por confirmar',evidence_source='Cisco Advisory HTML',evidence_detail=line)
        # Preserve text, never guess an exact fixed version from a table or prose.
        for line in sections.get('fixed software',[]):
            remedies.append('HTML (advisory geral): '+line)
        for line in sections.get('workarounds',[]):
            workarounds.append('HTML (advisory geral): '+line)
        if any(re.search(r'\breleased updated software\b|\breleased software updates that address\b',s,re.I) for s in sections.get('summary',[])):
            if out['fix_available']!='YES':
                out['fix_available']='ADVISORY_FIX_AVAILABLE'
            fix_sources.add('Cisco Advisory HTML (advisory geral)')
    # Tables provide scoped fixed releases; do not infer a fix from a range boundary.
    if sections and len(cve_ids(advisory,doc))==1 and cve and row.get('mapping_status')!='candidate_generic':
        affected_hits=list(affected_table_matches(row,sections))
        if affected_hits and not states:
            for interval, detail in affected_hits:
                if interval: ranges.add(' and '.join(f'{op} {v}' for op,v in interval))
            if len(affected_hits)==1 and affected_hits[0][0]:
                interval, detail=affected_hits[0]
                tests=[compare_bound(row['firmware'],op,v) for op,v in interval]
                for op,v in interval:
                    if op in ('<','<='): out.update(affected_version_max=v,affected_version_max_inclusive=str(op=='<='))
                    if op in ('>','>='): out['affected_version_min']=v
                exhaustive=any(re.search(r'only products listed.*known to be affected',line,re.I) for line in sections.get('products confirmed not vulnerable',[]))
                if all(t is True for t in tests):
                    out.update(vulnerability_status='VULNERABLE',reason_code='VERSION_IN_AFFECTED_RANGE',confidence='MEDIUM',evidence_source='Cisco HTML affected releases table',evidence_detail=detail,match_reason='Firmware dentro do intervalo documentado; condições por rever')
                elif exhaustive and None not in tests and False in tests:
                    out.update(vulnerability_status='NOT_AFFECTED',reason_code='VERSION_OUTSIDE_AFFECTED_RANGE',confidence='MEDIUM',evidence_source='Cisco HTML affected releases table',evidence_detail=detail,match_reason='Firmware fora do intervalo da tabela com âmbito explícito')
        table_hits = list(table_matches(row,sections))
        if table_hits:
            for fixed, interval, detail in table_hits:
                fixes.add(fixed); fix_sources.add('Cisco HTML fixed release table')
                if interval:
                    ranges.add(' and '.join(f'{op} {v}' for op,v in interval))
                    if len(table_hits)==1 and not states and out['vulnerability_status']=='POTENTIALLY_VULNERABLE' and all(compare_bound(row['firmware'],op,v) is True for op,v in interval):
                        out.update(vulnerability_status='VULNERABLE', reason_code='VERSION_IN_AFFECTED_RANGE',confidence='MEDIUM',evidence_source='Cisco HTML fixed release table',evidence_detail=detail,match_reason='Firmware dentro do intervalo da tabela Cisco; condições por rever')
                    for op,v in interval:
                        if op in ('<','<='): out.update(affected_version_max=v,affected_version_max_inclusive=str(op=='<='))
                        if op in ('>','>='): out['affected_version_min']=v
            if len(fixes)>1:
                out['remediation']='Múltiplas versões documentadas; validar ramo de firmware'
        # Explicit no-fix statements must identify the target family in the same paragraph.
        for line in sections.get('fixed software',[]):
            if identity_matches(row,line) and re.search(r'will not release (?:firmware|software) updates|no fix available',line,re.I):
                unavailable=True; fix_sources.add('Cisco HTML scoped no-fix statement')
    if fixes:
        out['fixed_version']=' | '.join(sorted(fixes)); out['fix_available']='YES'
    if unavailable:
        out['fix_available']='CONFLICTING' if out['fix_available'] in {'YES','ADVISORY_FIX_AVAILABLE'} else 'NO'
    out.update(affected_range=' | '.join(sorted(ranges)),remediation=' | '.join(dict.fromkeys(remedies)),workaround=' | '.join(dict.fromkeys(workarounds)),remediation_source=' | '.join(sorted(fix_sources)))
    if csaf_error:
        out['match_reason']+=' | '+csaf_error
    out['remediation_type'] = ('NO_ACTION_REQUIRED' if out['vulnerability_status']=='NOT_AFFECTED' else 'NO_FIX_AVAILABLE' if out['fix_available']=='NO' else 'FIRMWARE_UPDATE' if out['fix_available']=='YES' and out['fixed_version'] else 'MANUAL_REVIEW')
    if source_label != 'Cisco Advisory HTML':
        for field in ('evidence_source','remediation_source','remediation','workaround'):
            out[field] = out[field].replace('Cisco Advisory HTML',source_label).replace('Cisco HTML',source_label).replace('HTML (advisory geral)',source_label+' (advisory geral)')
    out = enrich32(row,doc,cve,advisory,out)
    if emit_debug:
        logging.debug('%s %s %s: %s | %s | tables=%d | fixed=%s',row['id'],cve,row['firmware'],out['reason_code'],out['evidence_detail'],len((sections or {}).get('_tables',[])),out['fixed_version'])
    return out


def cve_ids(advisory, doc):
    values = ' '.join(map(str,as_list(advisory.get('cves'))))
    if doc:
        values += ' ' + ' '.join(str(v.get('cve','')) for v in doc.get('vulnerabilities',[]))
    return sorted(set(re.findall(r'CVE-\d{4}-\d{4,}',values.upper()))) or ['']


def base_row(row):
    return {k:row.get(k,'') for k in ('id','hostname','model','firmware','product_family','mapping_status')}


def scan(client,row,target_cve=None):
    advisories, errors = {}, []
    try:
        plans = queries(row)
    except ValueError as exc:
        return [dict(base_row(row), vulnerability_status='UNKNOWN',scan_status='SCAN_ERROR',match_reason=str(exc))]
    successes = 0
    for path, params in plans:
        try:
            for a in client.search(path,params):
                advisories[a['advisoryId']] = a
            successes += 1
        except (requests.RequestException,ValueError,RuntimeError,OSError,KeyError) as exc:
            errors.append(f'{path} {params}: {exc}')
    status = 'COMPLETE' if not errors else 'PARTIAL' if successes else 'SCAN_ERROR'
    if not advisories:
        return [dict(base_row(row), scan_status=status, query_errors=' | '.join(errors),
                     vulnerability_status='NO_MATCHES_FOUND' if not errors and row.get('mapping_status') != 'candidate_generic' else 'UNKNOWN',
                     match_reason='Sem advisories encontrados; não comprova ausência de CVEs')]
    results = []
    for aid,a in advisories.items():
        if target_cve and a.get('cves') and target_cve.upper() not in cve_ids(a,None):
            continue
        doc, csaf_error = None, ''
        if a.get('csafUrl'):
            try:
                doc = client.csaf(a['csafUrl'])
            except (requests.RequestException,ValueError,RuntimeError,OSError,KeyError) as exc:
                csaf_error = f' | CSAF: {exc}'
        sections, html_error = None, ''
        preliminary = {cve: assess(row,doc,cve,a,csaf_error=csaf_error,emit_debug=False) for cve in cve_ids(a,doc) if not target_cve or cve==target_cve.upper()}
        if not preliminary: continue
        logging.debug('Advisory %s CSAF=%s products=%d',aid,bool(doc),len(product_records((doc or {}).get('product_tree',{}))))
        if HTML_FALLBACK and a.get('publicationUrl') and any(v['vulnerability_status']=='POTENTIALLY_VULNERABLE' or not v['fixed_version'] for v in preliminary.values()):
            try:
                sections = client.html_sections(a['publicationUrl'])
            except (requests.RequestException,ValueError,RuntimeError,OSError) as exc:
                html_error = f' | HTML: {exc}'
        for cve in preliminary:
            assessment = assess(row,doc,cve,a,sections,csaf_error)
            assessment['match_reason'] += html_error
            results.append(dict(base_row(row),advisory_id=aid,cve=cve,
                title=a.get('advisoryTitle',''),severity=a.get('sir',''),cvss_score=a.get('cvssBaseScore',''),
                published=a.get('firstPublished',''),last_updated=a.get('lastUpdated',''),
                scan_status='PARTIAL' if (csaf_error or html_error) and status=='COMPLETE' else status,
                **assessment,query_errors=' | '.join(errors),
                advisory_url=a.get('publicationUrl',''),csaf_url=a.get('csafUrl','')))
    return results


def main():
    parser=argparse.ArgumentParser(description='Cisco CVE Finder V3.2 (Cisco sources only)')
    parser.add_argument('--debug',action='store_true')
    parser.add_argument('--device',help='Filter device ID')
    parser.add_argument('--cve',help='Filter CVE ID in output')
    parser.add_argument('--input',type=Path,default=INPUT)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.WARNING,format='%(levelname)s %(message)s')
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    source=args.input
    destination=args.output or (ROOT/'cve_results_debug.csv' if args.device or args.cve else OUTPUT)
    if not source.is_file():
        raise SystemExit(f'Inventário não encontrado: {source}')
    with source.open(encoding='utf-8-sig',newline='') as f:
        reader = csv.DictReader(f)
        required = {'id','hostname','model','firmware','product_family','mapping_status','query_method','os_type','cisco_product_name','cisco_product_name_alt'}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f'Colunas em falta: {sorted(missing)}')
        inventory = list(reader)
    if args.device: inventory=[r for r in inventory if r["id"].casefold()==args.device.casefold()]
    if not inventory: raise SystemExit("Nenhum equipamento selecionado")
    client = Client()
    results = []
    for i,row in enumerate(inventory,1):
        print(f'[{i}/{len(inventory)}] {row["hostname"]} | {row["model"]} | {row["firmware"]}',flush=True)
        findings = scan(client,row,args.cve)
        results.extend(findings)
        print(f'  {len(findings)} registo(s) | {findings[0]["scan_status"] if findings else "NO_MATCH"}',flush=True)
    if args.cve: results=[r for r in results if r.get('cve','').upper()==args.cve.upper()]
    with destination.open('w',encoding='utf-8-sig',newline='') as f:
        writer = csv.DictWriter(f,fieldnames=FIELDS)
        writer.writeheader()
        # Prevent spreadsheet formula interpretation of external text.
        for row in results:
            writer.writerow({k: "'"+v if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')) else v for k,v in row.items()})
    print(f'Exportado: {destination} ({len(results)} registos)')


if __name__ == '__main__':
    main()
