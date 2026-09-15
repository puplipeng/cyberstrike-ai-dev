"""Passive inventory reconciliation. Never scans targets or calls a model.

All data/checkpoints belong in an explicitly selected directory outside Git.
The platform deduplicates by domain, port, protocol (not IP). Keep every
observation in evidence.jsonl before collapsing services for the platform.
"""
from __future__ import annotations
import argparse, collections, csv, datetime as dt, getpass, hashlib, ipaddress
import json, pathlib, re, time, urllib.error, urllib.parse, urllib.request

UTC = dt.timezone.utc
VERSION = 'inventory-v1'
FIELDS = 'ip,port,domain,time,service.name,service.http.host,service.http.title,service.http.server,location.country_cn,location.province_cn,location.city_cn'
MANAGED = ('优先级:', '分级依据:', '索引状态:', '归属:', '复核:', '来源:', '发现:', '多IP:', '协议:')

def save(path, value):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(path)

def load(path):
    return json.loads(pathlib.Path(path).read_text(encoding='utf-8'))

class API:
    def __init__(self, password, base='http://127.0.0.1:8080'):
        if base != 'http://127.0.0.1:8080':
            raise ValueError('Only the local platform is supported')
        self.base, self.token = base, ''
        self.token = self.call('/api/auth/login', {'username':'admin','password':password})['token']
    def call(self, path, data=None, method=None, timeout=90):
        headers = {'Content-Type':'application/json'}
        if self.token: headers['Authorization'] = 'Bearer ' + self.token
        req = urllib.request.Request(self.base+path, data=None if data is None else json.dumps(data).encode(), headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r: return json.load(r)
        except urllib.error.HTTPError as e:
            # Do not log arbitrary upstream error text, which may contain keys.
            raise RuntimeError(f'{path.split("?")[0]} HTTP {e.code}') from None
    def close(self):
        try: self.call('/api/auth/logout', {})
        finally: self.token = ''

def hostname(value):
    value = str(value or '').strip()
    if not value or any(c.isspace() for c in value) or '\\' in value: return ''
    try:
        p = urllib.parse.urlsplit(value if '://' in value else '//'+value)
        if p.username is not None or p.password is not None: return ''
        host = (p.hostname or '').rstrip('.').lower().encode('idna').decode()
        ipaddress.ip_address(host)
        return ''
    except ValueError:
        return host if 'host' in locals() and valid_domain(host) else ''
    except UnicodeError: return ''

def valid_domain(host):
    return 0 < len(host) <= 253 and '.' in host and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) and (s[2:4]!='--' or s.startswith('xn--')) for s in host.split('.'))

def within(host, root):
    return bool(host and root and (host == root or host.endswith('.'+root)))

def valid_ip(value):
    try: return str(ipaddress.ip_address(str(value or '').strip().strip('[]')))
    except ValueError: return ''

def date(value):
    try:
        x = dt.datetime.fromisoformat(str(value).replace('Z','+00:00'))
        return x.replace(tzinfo=UTC) if x.tzinfo is None else x.astimezone(UTC)
    except (ValueError, TypeError): return None

def key(a):
    return (a.get('domain','').lower(), int(a.get('port') or 0), a.get('protocol','').lower())

def csv_rows(path):
    with open(path, encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        required = {'公司','匹配主域名','host','IP','端口','采集时间'}
        if not required <= set(reader.fieldnames or []): raise ValueError('CSV missing required columns')
        return list(reader)

def normalize_csv(r, line):
    host, root = hostname(r['host']), str(r['匹配主域名']).lower().strip()
    if not host: return None, '主机名格式不符合平台域名约束，保留待复核'
    if not valid_domain(root) or not within(host, root): return None, '域名不在声明的主域名下'
    try:
        p = urllib.parse.urlsplit(r['host'] if '://' in r['host'] else '//'+r['host'])
        port = int(r['端口'])
        if not 1 <= port <= 65535 or (p.port and p.port != port): return None, '端口无效或冲突'
    except ValueError: return None, '端口解析失败'
    ip = valid_ip(r['IP'])
    if r['IP'].strip() and not ip: return None, 'IP无效'
    protocol = p.scheme.lower() if p.scheme else {80:'http',443:'https'}.get(port,'')
    if protocol and not re.fullmatch('[a-z0-9_.+-]{1,32}',protocol): return None,'协议无效'
    return dict(company=r['公司'],root=root,domain=host,host=host,ip=ip,port=port,protocol=protocol,
                source='fofa', collected_at=r['采集时间'], source_time='', csv_line=line,
                protocol_inferred=not bool(p.scheme) and bool(protocol),
                source_status=r.get('公司采集状态',''), query_id=r.get('查询编号','')), None

def snapshot(api, out, source):
    if (out/'baseline.json').exists(): raise ValueError('Baseline already exists; do not overwrite')
    projects = api.call('/api/projects?limit=1000')['projects']
    assets, page = [], 1
    while True:
        d = api.call(f'/api/assets?page_size=100&page={page}&sort_by=created_at&sort_order=asc')
        assets += d['assets']
        if page >= d['total_pages']: break
        page += 1
    save(out/'baseline.json', assets)
    save(out/'projects-before.json', projects)
    rows = csv_rows(source)
    counts, roots, issues, observations = collections.Counter(), collections.defaultdict(set), [], []
    for line,r in enumerate(rows,2):
        counts[r['公司']] += 1
        a, err = normalize_csv(r,line)
        if err: issues.append({'line':line,'reason':err,'row':r}); continue
        roots[a['company']].add(a['root']); observations.append(a)
    with (out/'csv-observations.jsonl').open('w',encoding='utf-8') as f:
        for a in observations: f.write(json.dumps(a,ensure_ascii=False)+'\n')
    save(out/'csv-issues.json',issues)
    manifest = {'source':str(source),'sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
                'created_at':dt.datetime.now(UTC).isoformat(),'csv_rows':len(rows),'valid_rows':len(observations),
                'company_counts':dict(counts),'roots':{c:sorted(r) for c,r in sorted(roots.items())},
                'baseline_count':len(assets),'csv_rejected':len(issues)}
    save(out/'manifest.json',manifest)
    print(json.dumps(manifest,ensure_ascii=False),flush=True)

def collect(api, out, per_root=100):
    config = api.call('/api/config')
    if config.get('quake',{}).get('base_url','').rstrip('/') != 'https://quake.360.net/api/v3/search/quake_service':
        raise ValueError('Quake is not configured to its official endpoint; stopping')
    manifest = load(out/'manifest.json'); index = []
    for company,roots in manifest['roots'].items():
        for root in roots:
            fn = out/'quake'/(root+'.json')
            if fn.exists(): d=load(fn)
            else:
                try:
                    d=api.call('/api/fofa/search',{'provider':'quake','query':f'domain:"{root}"','size':per_root,'page':1,'fields':FIELDS,'full':True})
                    save(fn,d)
                except Exception as e:
                    index.append({'company':company,'root':root,'error':str(e)})
                    save(out/'quake-index.json',index)
                    print(json.dumps(index[-1],ensure_ascii=False),flush=True)
                    # Preserve partial work and avoid burning quota on persistent errors.
                    raise
                time.sleep(.5)
            item={'company':company,'root':root,'returned':len(d.get('results') or []),'total':d.get('total',0),
                  'complete':len(d.get('results') or []) >= d.get('total',0)}
            index.append(item);save(out/'quake-index.json',index)
            print(json.dumps(item,ensure_ascii=False),flush=True)

def normalize_quake(r, company, root):
    vals = [r.get('service.http.host'),r.get('domain')]
    hosts=set()
    for value in vals:
        for v in value if isinstance(value,list) else [value]:
            h=hostname(v)
            if within(h,root):hosts.add(h)
    # A shared IP or root-domain field alone must not override a foreign HTTP host.
    http_host=hostname(r.get('service.http.host'))
    if http_host and not within(http_host,root):return []
    if http_host:hosts={http_host}
    try: port=int(r.get('port') or 0)
    except (ValueError,TypeError):return []
    if not 1<=port<=65535:return []
    protocol=str(r.get('service.name') or '').lower()
    protocol={'http/ssl':'https','http/tls':'https','https/ssl':'https'}.get(protocol,protocol)
    explicit=str(r.get('service.http.host') or '')
    if explicit.startswith('https://'):protocol='https'
    elif explicit.startswith('http://'):protocol='http'
    elif protocol in ('http','https') and port==443:protocol='https'
    if not re.fullmatch('[a-z0-9_.+-]{1,32}',protocol):protocol={80:'http',443:'https'}.get(port,'')
    return [dict(company=company,root=root,host=h,domain=h,port=port,protocol=protocol,ip=valid_ip(r.get('ip')),
                 source='quake',source_time=str(r.get('time') or ''),collected_at=dt.datetime.now(UTC).isoformat(),
                 title=str(r.get('service.http.title') or '').strip()[:500],server=str(r.get('service.http.server') or '').strip()[:255],
                 country=str(r.get('location.country_cn') or '')[:255],province=str(r.get('location.province_cn') or '')[:255],city=str(r.get('location.city_cn') or '')[:255]) for h in sorted(hosts)]

def complete_small_roots(api, out):
    """Finish inexpensive roots; never attempt millions of tenant-domain rows."""
    config=api.call('/api/config')
    if config.get('quake',{}).get('base_url','').rstrip('/')!='https://quake.360.net/api/v3/search/quake_service':raise ValueError('Official Quake endpoint required')
    index=load(out/'quake-index.json')
    for item in index:
        if item.get('complete') or not 100<item.get('total',0)<=300:continue
        root=item['root'];fn=out/'quake'/(root+'.json');d=load(fn)
        for page in range(2,(item['total']+99)//100+1):
            pagefile=out/'quake-pages'/f'{root}-{page}.json'
            if pagefile.exists():extra=load(pagefile)
            else:
                extra=api.call('/api/fofa/search',{'provider':'quake','query':f'domain:"{root}"','size':100,'page':page,'fields':FIELDS,'full':True})
                save(pagefile,extra);time.sleep(.5)
            d['results'].extend(extra.get('results') or [])
        # Stable dedup makes checkpoint resumption safe, though live pagination
        # cannot guarantee a point-in-time snapshot of the provider index.
        unique={json.dumps(r,sort_keys=True,ensure_ascii=False):r for r in d['results']}
        d['results']=list(unique.values());d['results_count']=len(d['results']);save(fn,d)
        item['returned']=len(d['results']);item['complete']=item['returned']>=item['total'];save(out/'quake-index.json',index)
        print(json.dumps(item,ensure_ascii=False),flush=True)

def classify(a, now):
    """Scanning order, not exploitability or business criticality. Unknown age != new."""
    if not a.get('domain'):return 'P3','仅IP资产，归属与用途待确认',['索引状态:时间未知']
    prefix=a['domain'][:-len(a['root'])].strip('.')
    tokens=set(re.split(r'[^a-z0-9]+',prefix.lower()))
    title=a.get('title','').lower()
    age=None
    seen=date(a.get('source_time'))
    if seen and seen<=now+dt.timedelta(days=1):age=(now-seen).total_seconds()/86400
    tags=[]
    if age is None:tags.append('索引状态:时间未知')
    elif age<=30:tags.append('索引状态:近30天观测')
    elif age>365:tags.append('索引状态:超过1年未观测')
    else:tags.append('索引状态:历史观测')
    core=prefix in {'','www'} or bool(tokens & {'sso','passport','oauth','iam','pay','payment','wallet','core','account','accounts'}) or a.get('criticality')=='critical'
    edge=bool(tokens & {'dev','test','testing','uat','stage','staging','sandbox','beta','demo','pre','preview','sit','qa','srm','xsrm','supplier','vendor','partner','dealer','dealers','b2b'}) or any(re.fullmatch(r'(dev|test|uat|stage|pre|sit|qa)\d+',t) for t in tokens) or a.get('environment') in {'testing','staging','development'}
    static=bool(tokens & {'cdn','static','img','image','images','video','vod','download','downloads','assets','media'}) or any(x in a['root'] for x in ['xhscdn.','sinaimg.'])
    noise=any(x in title for x in ['web应用防火墙','welcome to nginx','403 forbidden','404 not found','access denied','验证码拦截','attention required','just a moment'])
    if core:return 'P4','核心业务候选，后置评估',tags
    if a.get('status')=='inactive':return 'P4','平台已标记停用',tags
    if age is not None and age>365:return 'P4','索引超过1年未观测，先核实存活',tags
    if a.get('fanout_suspected'):
        return 'P3','同后缀同IP大量域名，疑似泛解析，先核实',tags
    if a.get('tenant_suspected'):
        return 'P3','客户租户页面候选，需单独确认归属',tags
    if noise:return 'P3','WAF或默认错误页面',tags
    if static:return 'P3','静态内容或分发服务候选',tags
    if a.get('protocol') not in {'http','https'}:return 'P3','仅服务端口线索，业务用途未确认',tags
    if edge:return 'P1','测试或供应商等边缘业务候选',tags
    if age is not None and age<=30:return 'P1','近30天观测的非核心业务候选，非上线时间',tags
    if a.get('verified_new'):return 'P1','已有基线后首次新增，需人工确认上线时间',tags
    return 'P2','常规业务或信息不足，待确认用途',tags

def assemble(out):
    m=load(out/'manifest.json'); now=date(m['created_at']); observations=[]
    with (out/'csv-observations.jsonl').open(encoding='utf-8') as f:observations.extend(json.loads(l) for l in f)
    rejected=[]
    for company, roots in m['roots'].items():
        for root in roots:
            fn=out/'quake'/(root+'.json')
            if not fn.exists():continue
            for i,r in enumerate(load(fn).get('results') or []):
                aa=normalize_quake(r,company,root)
                if not aa:rejected.append({'company':company,'root':root,'index':i,'reason':'缺少范围内主机、端口异常或HTTP主机归属冲突'})
                observations.extend(aa)
    baseline=load(out/'baseline.json'); matched_ids=set()
    for b in baseline:
        matches=[(c,root) for c,roots in m['roots'].items() for root in roots if within(b.get('domain',''),root)]
        if len({c for c,r in matches})!=1:continue
        company,root=max(matches,key=lambda x:len(x[1])); matched_ids.add(b['id'])
        observations.append({**b,'company':company,'root':root,'original_source':b.get('source',''),'source':'platform','source_time':'','collected_at':m['created_at']})
    # Resolve only unknown protocol observations against an unambiguous known service.
    known=collections.defaultdict(set)
    for a in observations:
        if a.get('protocol'):known[(a['domain'],a['port'])].add(a['protocol'])
    for a in observations:
        if a['source']!='platform' and not a.get('protocol') and len(known[(a['domain'],a['port'])])==1:
            a['protocol']=next(iter(known[(a['domain'],a['port'])]));a['protocol_resolved']=True
    with (out/'evidence.jsonl').open('w',encoding='utf-8') as f:
        for a in observations:f.write(json.dumps(a,ensure_ascii=False)+'\n')
    groups=collections.defaultdict(list)
    for a in observations:groups[key(a)].append(a)
    # This is a passive triage signal, NOT proof of wildcard DNS or a reason
    # to delete an asset. Shared infrastructure can also produce this pattern.
    fanouts=collections.defaultdict(set)
    for a in observations:
        prefix=a['domain'][:-len(a['root'])].strip('.')
        if '.' not in prefix or not a.get('ip'):continue
        zone=prefix.split('.')[-1]+'.'+a['root']
        fanouts[(a['company'],zone,a['ip'])].add(a['domain'])
    clusters={k:len(v) for k,v in fanouts.items() if len(v)>=30}
    save(out/'fanout-clusters.json',[{'company':c,'zone':z,'ip':ip,'domain_count':n,'status':'suspected, not DNS-verified'} for (c,z,ip),n in sorted(clusters.items())])
    merged=[]; conflicts=[]
    for k,items in groups.items():
        companies={a['company'] for a in items}
        if len(companies)!=1:conflicts.append({'key':k,'companies':sorted(companies)});continue
        old=next((a for a in items if a['source']=='platform'),None)
        # Indexed observation wins over undated export for service metadata; a
        # current export does NOT assert that an IP mapping is currently live.
        ranked=sorted(items,key=lambda a:(bool(a.get('source_time')),a.get('source_time',''),a['source']=='platform'),reverse=True)
        a=dict(old or ranked[0]);a.update(domain=k[0],host=(old or {}).get('host') or k[0],port=k[1],protocol=k[2])
        for field in ['title','server','country','province','city','ip']:
            value=next((x[field] for x in ranked if x.get(field)),a.get(field,''));a[field]=value
        a['source_time']=next((x['source_time'] for x in ranked if x.get('source_time')),'')
        sources=set(x['source'] for x in items)
        if old and old.get('original_source'):sources.add(old['original_source'])
        # Source field has one value; all sources remain in tags + structured provenance.
        a['source']='quake' if 'quake' in sources else ('fofa' if 'fofa' in sources else (old or {}).get('original_source','manual'))
        ips=sorted({x.get('ip') for x in items if x.get('ip')})
        prefix=a['domain'][:-len(a['root'])].strip('.')
        zone=(prefix.split('.')[-1]+'.'+a['root']) if prefix else a['root']
        a['fanout_suspected']=any((a['company'],zone,ip) in clusters for ip in ips)
        a['tenant_suspected']=a['domain'].endswith('.en.alibaba.com') or (a['root']=='1688.com' and prefix.isdigit()) or 'company overview -' in a['title'].lower()
        a['crosscheck_sources']=sorted(sources);a['all_ips']=ips
        a['existing_id']=old['id'] if old else ''
        a['tags']=[t for t in (old or {}).get('tags',[]) if not t.startswith(MANAGED)]
        tier,reason,extra=classify(a,now)
        a['priority']=tier;a['priority_reason']=reason
        a['tags']+=['优先级:'+tier,'分级依据:'+reason,'归属:CSV声明主域名','发现:存量基线' if old else '发现:本轮首次入库']+extra
        a['tags']+=['来源:'+s for s in sorted(sources)]
        if len(ips)>1:a['tags'].append('多IP:保留全部观测，未判定当前IP')
        if a['fanout_suspected']:a['tags'].append('复核:疑似泛解析或批量探测噪声')
        if a['tenant_suspected']:a['tags'].append('复核:客户租户归属待确认')
        if any(x.get('protocol_inferred') for x in items):a['tags'].append('协议:含端口推定')
        a['source_query']=json.dumps({'schema':VERSION,'root':a['root'],'sources':sorted(sources),
            'query':'domain:"'+a['root']+'"','csv_sha256':m['sha256'],'collected_at':m['created_at'],
            'indexed_at':a['source_time'] or None,'age':'unknown: collection date is not launch date',
            'priority':tier,'reason':reason,'ips':ips[:20],'ip_count':len(ips),
            'evidence_file':'evidence.jsonl','previous_source_query':(old or {}).get('source_query','')},ensure_ascii=False)
        if len(a['tags'])>30:raise ValueError('Too many tags; refusing to discard existing labels')
        merged.append(a)
    # One entry per domain is recommended first; still retain every port and IP observation.
    by_domain=collections.defaultdict(list)
    for a in merged:by_domain[(a['company'],a['domain'])].append(a)
    for entries in by_domain.values():
        p1=[a for a in entries if a['priority']=='P1']
        if len(p1)<2:continue
        preferred=min(p1,key=lambda a:(0 if a['protocol']=='https' and a['port']==443 else 1 if a['protocol']=='http' and a['port']==80 else 2,not bool(a['title']),a['port']))
        for a in p1:
            if a is preferred:continue
            a['priority']='P2';a['priority_reason']='同域名补充服务，先评估首选入口'
            a['tags']=[t for t in a['tags'] if not t.startswith(('优先级:','分级依据:'))]+['优先级:P2','分级依据:'+a['priority_reason']]
            prov=json.loads(a['source_query']);prov.update(priority='P2',reason=a['priority_reason']);a['source_query']=json.dumps(prov,ensure_ascii=False)
    merged.sort(key=lambda a:(a['company'],a['priority'],a['domain'],a['port'],a['protocol']))
    summary=[]
    for c,roots in m['roots'].items():
        aa=[a for a in merged if a['company']==c]
        summary.append({'company':c,'roots':roots,'csv_rows':m['company_counts'][c],'services':len(aa),
                        'domains':len({a['domain'] for a in aa}),'ips':len({ip for a in aa for ip in a['all_ips']}),
                        'existing':sum(bool(a['existing_id']) for a in aa),'new_to_platform':sum(not a['existing_id'] for a in aa),
                        'both_sources':sum('fofa' in a['crosscheck_sources'] and 'quake' in a['crosscheck_sources'] for a in aa),
                        'quake_only':sum('quake' in a['crosscheck_sources'] and 'fofa' not in a['crosscheck_sources'] for a in aa),
                        'priority_counts':dict(collections.Counter(a['priority'] for a in aa))})
    save(out/'merged.json',merged);save(out/'summary.json',summary)
    save(out/'quake-rejected.json',rejected);save(out/'ownership-conflicts.json',conflicts)
    print(json.dumps({'services':len(merged),'summary':summary,'conflicts':len(conflicts),'quake_rejected':len(rejected)},ensure_ascii=False),flush=True)

def apply(api,out):
    manifest=load(out/'manifest.json');rows=load(out/'merged.json')
    digest=hashlib.sha256((out/'merged.json').read_bytes()).hexdigest()
    statefile=out/'import-state.json'
    if statefile.exists():
        state=load(statefile)
        if state.get('merged_sha256')!=digest:raise ValueError('Merged input changed after import; explicit reconciliation is required')
        if state.get('complete'):
            publish_and_verify(api,out)
            return
    else:
        if (out/'import-receipts.json').exists():raise ValueError('Receipts have no input fingerprint; do not resume by row offset')
        save(statefile,{'merged_sha256':digest,'complete':False})
    projects=api.call('/api/projects?limit=1000')['projects'];mapping={}
    for company, roots in manifest['roots'].items():
        matches=[p for p in projects if p['name']==company]
        if len(matches)>1:raise ValueError('Duplicate project names: '+company)
        if matches:
            p=matches[0]
            try:scope=json.loads(p.get('scope_json') or '{}')
            except ValueError:raise ValueError('Existing project has invalid scope JSON: '+company)
            if not isinstance(scope,dict):raise ValueError('Existing project scope is not an object: '+company)
            scope['domains']=sorted(set(scope.get('domains',[]))|set(roots))
            scope['inventory_ownership_source']='user CSV; domain suffix association, not proof of tenant ownership'
            api.call('/api/projects/'+p['id'],{'scope_json':json.dumps(scope,ensure_ascii=False)},method='PUT')
        else:
            p=api.call('/api/projects',{'name':company,'description':'公开资产清单：用户 CSV 与 Quake 被动索引交叉收纳。主域名归属来自用户 CSV，未主动探测。分级是评估顺序，不代表漏洞、实际上线时间或业务价值。',
                   'scope_json':json.dumps({'domains':roots,'mode':'passive','ownership_source':'user CSV'},ensure_ascii=False),'status':'active'})
        mapping[company]=p['id']
    save(out/'project-mapping.json',mapping)
    receipts=load(out/'import-receipts.json') if (out/'import-receipts.json').exists() else []
    done={r['batch'] for r in receipts}
    payload_fields={'host','ip','port','domain','protocol','title','server','country','province','city','source','source_query','status','tags','responsible_person','department','business_system','environment','criticality'}
    for start in range(0,len(rows),500):
        if start in done:continue
        batch=rows[start:start+500];payload=[]
        for a in batch:
            p={k:v for k,v in a.items() if k in payload_fields};p['project_id']=mapping[a['company']];payload.append(p)
        result=api.call('/api/assets/import',{'assets':payload},timeout=240)
        if result.get('created',0)+result.get('updated',0)!=len(batch) or result.get('skipped',0):raise RuntimeError('Import count mismatch: '+str(result))
        receipts.append({'batch':start,'count':len(batch),**result});save(out/'import-receipts.json',receipts)
        print(json.dumps({'through':start+len(batch),'total':len(rows),**result}),flush=True)
    publish_and_verify(api,out)
    save(statefile,{'merged_sha256':digest,'complete':True})

def publish_and_verify(api,out):
    manifest=load(out/'manifest.json');mapping=load(out/'project-mapping.json')
    # Store an authenticated project summary instead of putting inventory data in public static files.
    for s in load(out/'summary.json'):
        coverage=[i for i in load(out/'quake-index.json') if i['company']==s['company']]
        body=json.dumps({**s,'method':'CSV + Quake passive crosscheck','collection_date':manifest['created_at'],
            'quake_coverage':coverage,
            'limits':'CSV is partial; Quake sampling per root. Recent observation is not creation time. No vulnerability scans.',
            'priorities':{'P1':'边缘/测试/供应商或近期观测业务的首选入口','P2':'常规及同站补充服务','P3':'静态/CDN/WAF/泛解析/租户/纯端口候选','P4':'核心候选/停用/长期未观测'}},ensure_ascii=False,indent=2)
        api.call('/api/projects/'+mapping[s['company']]+'/facts',{'fact_key':'asset-map-20260909','category':'asset','summary':'资产交叉收纳与评估顺序（2026-09-09）','body':body,'confidence':'tentative','pinned':True})
    checks=[]
    for s in load(out/'summary.json'):
        pid=mapping[s['company']]
        total=api.call('/api/assets?project_id='+pid+'&page_size=1')['total']
        counts={}
        for tier in ['P1','P2','P3','P4']:
            q=urllib.parse.urlencode({'project_id':pid,'tag':'优先级:'+tier,'page_size':1})
            counts[tier]=api.call('/api/assets?'+q)['total']
        checks.append({'company':s['company'],'project_id':pid,'total':total,'expected_import':s['services'],'priority_counts':counts,'expected_priority_counts':s['priority_counts']})
    save(out/'verification.json',checks)
    for check in checks:
        if check['priority_counts']!={k:check['expected_priority_counts'].get(k,0) for k in check['priority_counts']}:raise RuntimeError('Priority verification mismatch: '+check['company'])
    print('VERIFIED',json.dumps(checks,ensure_ascii=False),flush=True)

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['snapshot','collect','assemble','apply']);p.add_argument('--out',required=True,type=pathlib.Path);p.add_argument('--csv',type=pathlib.Path);p.add_argument('--per-root',type=int,default=100)
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    if args.action=='assemble':assemble(args.out);return
    password=getpass.getpass('Local platform password: ');api=API(password);password=''
    try:
        if args.action=='snapshot':snapshot(api,args.out,args.csv)
        elif args.action=='collect':collect(api,args.out,args.per_root)
        else:apply(api,args.out)
    finally:api.close()
if __name__=='__main__':main()
