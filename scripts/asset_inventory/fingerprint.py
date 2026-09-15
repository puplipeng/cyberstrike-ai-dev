"""Bounded read-only Web fingerprint batches, invoked by the platform tool queue.

Targets come exclusively from a local asset snapshot. No arbitrary target argument,
credentials, probes, browser execution, cross-host redirects or private IP requests.
"""
from __future__ import annotations
import argparse, collections, concurrent.futures, datetime, hashlib, html.parser
import http.client, ipaddress, json, os, pathlib, re, socket, sqlite3, ssl
import subprocess, threading, time, urllib.parse
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA = ROOT / 'data' / 'asset-fingerprints'
BATCH = 100
RULES = {
    'HZero': [r'hzero-(?:front|oauth|ui|iam|platform)', r'hzero\.config', r'<title[^>]*>\s*HZERO\s*(?:</title>|[-|])'],
    'Casdoor': [r'<title[^>]*>\s*Casdoor\s*</title>', r'casdoor[ /_-](?:sdk|oauth|signin|login)'],
    'Next.js': [r'__NEXT_DATA__', r'/_next/static/'],
    'Nuxt': [r'__NUXT__', r'/_nuxt/'],
    'Angular': [r'ng-version\s*='],
    'Vue': [r'__VUE__', r'vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js'],
    'React': [r'__REACT_DEVTOOLS_GLOBAL_HOOK__', r'react-dom(?:\.production)?(?:\.min)?\.js'],
    'WordPress': [r'/wp-content/', r'/wp-includes/'],
    'ThinkPHP': [r'x-powered-by:\s*thinkphp'],
    'Spring': [r'Whitelabel Error Page'],
    'nginx': [r'server:\s*nginx'],
    'OpenResty': [r'server:\s*openresty'],
    'Tengine': [r'server:\s*tengine'],
    'Apache': [r'server:\s*apache'],
    'IIS': [r'server:\s*microsoft-iis'],
    'Tomcat': [r'apache tomcat/'],
}
PATTERNS = {name:[re.compile(p,re.I) for p in rules] for name,rules in RULES.items()}

def db_sql(query):
    cfg=yaml.safe_load((ROOT/'config.local.yaml').read_text(encoding='utf8'))
    u=urllib.parse.urlsplit(cfg['database']['dsn'])
    if u.scheme not in ('postgres','postgresql') or u.hostname not in ('localhost','127.0.0.1','::1'):
        raise ValueError('Only the configured local PostgreSQL URL is supported')
    env=os.environ.copy()
    env.update(PGHOST=u.hostname,PGPORT=str(u.port or 5432),PGDATABASE=u.path.lstrip('/'),PGUSER=urllib.parse.unquote(u.username or ''),PGPASSWORD=urllib.parse.unquote(u.password or ''),PGCLIENTENCODING='UTF8')
    psql=ROOT.parent/'runtime/pgsql/bin/psql.exe'
    if not psql.exists():psql=pathlib.Path('psql')
    r=subprocess.run([str(psql),'-X','-q','-A','-t','-v','ON_ERROR_STOP=1'],input=query,text=True,encoding='utf8',env=env,capture_output=True,timeout=60)
    if r.returncode:raise RuntimeError('Local database operation failed; no remote response logged')
    return r.stdout.strip()

def job_path(job):
    if not re.fullmatch(r'[a-z0-9-]{1,64}',job):raise ValueError('Invalid job ID')
    return DATA / job

def connect(job):
    p=job_path(job)/'progress.sqlite'
    if not p.is_file():raise ValueError('Prepare the asset snapshot first')
    c=sqlite3.connect(p,timeout=10)
    c.execute('PRAGMA journal_mode=WAL')
    return c

def prepare(job, asset_ids=None):
    p=job_path(job)
    where='' if asset_ids is None else ' WHERE id IN ('+','.join(quote(x) for x in asset_ids)+')'
    rows=[json.loads(x) for x in db_sql("BEGIN READ ONLY; SELECT row_to_json(a) FROM (SELECT id,host,domain,port,protocol,title,server,project_id FROM assets"+where+" ORDER BY id) a; COMMIT;").splitlines() if x.startswith('{')]
    if asset_ids is not None and {r['id'] for r in rows} != set(asset_ids):
        raise ValueError('Some selected assets no longer exist; refresh the asset list')
    p.mkdir(parents=True,exist_ok=False)
    c=sqlite3.connect(p/'progress.sqlite')
    c.execute('CREATE TABLE items(seq INTEGER PRIMARY KEY,asset_id TEXT UNIQUE,payload TEXT,result TEXT,applied INTEGER NOT NULL DEFAULT 0)')
    c.executemany('INSERT INTO items(seq,asset_id,payload) VALUES(?,?,?)',[(i,r['id'],json.dumps(r,ensure_ascii=False)) for i,r in enumerate(rows)])
    c.commit();c.close()
    manifest={'job':job,'assets':len(rows),'batch_size':BATCH,'batches':(len(rows)+BATCH-1)//BATCH,'created_at':now(),'requests_per_asset':4,'max_response_bytes':65536,'workers':8,'global_requests_per_second':5,'per_ip_interval_seconds':1,'purpose':'read-only Web fingerprint; no vulnerability checks'}
    (p/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf8')
    return manifest

def selection_ids(raw):
    ids=raw.split(',')
    if not 1<=len(ids)<=BATCH or any(not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',x) for x in ids) or len(set(ids))!=len(ids):
        raise ValueError('Supply 1-100 unique asset IDs, comma separated')
    return ids

def run_selection(job, raw_ids):
    ids=selection_ids(raw_ids)
    p=job_path(job)
    DATA.mkdir(parents=True,exist_ok=True)
    # Preparation and resumed execution must never silently change the selected scope.
    with open(DATA/(job+'.prepare.lock'),'a+b') as lock:
        if os.name=='nt':
            import msvcrt
            lock.seek(0);lock.write(b'0');lock.flush();lock.seek(0)
            msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if not p.exists():prepare(job,ids)
        with connect(job) as c:
            existing={r[0] for r in c.execute('SELECT asset_id FROM items')}
        c.close()
        if existing!=set(ids):raise ValueError('Job ID belongs to a different asset selection')
    return run_batch(job,0)

def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()

def target(a):
    proto=str(a.get('protocol') or '').lower()
    raw=a.get('host') or a.get('domain') or ''
    u=urllib.parse.urlsplit(raw if '://' in raw else '//'+raw)
    if u.username or u.password or (proto and proto not in ('http','https')):return None
    host=(a.get('domain') or u.hostname or '').rstrip('.').lower()
    if not host or any(ch in host for ch in '/\\@\r\n\t '):return None
    host=host.encode('idna').decode('ascii')
    port=int(a.get('port') or u.port or (443 if (proto or u.scheme)=='https' else 80))
    scheme=proto or u.scheme or ({80:'http',443:'https',8080:'http',8000:'http',8443:'https'}.get(port))
    if scheme not in ('http','https') or not 1<=port<=65535:return None
    netloc=('['+host+']' if ':' in host else host)+':'+str(port)
    return urllib.parse.urlunsplit((scheme,netloc,'/','',''))

class LimitedHTML(html.parser.HTMLParser):
    def __init__(self):super().__init__();self.scripts=[];self.title='';self.in_title=False
    def handle_starttag(self,tag,attrs):
        if tag=='title':self.in_title=True
        if tag=='script' and len(self.scripts)<12:
            value=dict(attrs).get('src','')
            if value:self.scripts.append(value)
    def handle_endtag(self,tag):
        if tag=='title':self.in_title=False
    def handle_data(self,data):
        if self.in_title:self.title=(self.title+data)[:200]

class RateLimit:
    def __init__(self):self.lock=threading.Lock();self.next=0.;self.ips={}
    def wait(self,ip):
        with self.lock:
            stamp=max(time.monotonic(),self.next,self.ips.get(ip,0.))
            self.next=stamp+.2;self.ips[ip]=stamp+1.
        time.sleep(max(0,stamp-time.monotonic()))

def public_addresses(host,port):
    ips=list(dict.fromkeys(x[4][0] for x in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)))
    if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):raise ValueError('non-public-address')
    return ips

def same_origin(a,b):
    x,y=urllib.parse.urlsplit(a),urllib.parse.urlsplit(b)
    def origin(u):return (u.scheme,u.hostname,u.port or (443 if u.scheme=='https' else 80))
    return origin(x)==origin(y) and not y.username and not y.password

def fetch(url,limiter,deadline):
    u=urllib.parse.urlsplit(url)
    if u.scheme not in ('http','https') or u.username or u.password:raise ValueError('invalid-url')
    port=u.port or (443 if u.scheme=='https' else 80)
    ips=public_addresses(u.hostname,port)
    if time.monotonic()>=deadline:raise TimeoutError()
    ip=ips[0];limiter.wait(ip)
    timeout=max(.1,min(6.,deadline-time.monotonic()))
    # Pin the validated public address. Preserve original Host and TLS SNI.
    conn=http.client.HTTPConnection(u.hostname,port,timeout=timeout)
    sock=socket.create_connection((ip,port),timeout=timeout)
    try:
        if u.scheme=='https':sock=ssl.create_default_context().wrap_socket(sock,server_hostname=u.hostname)
        conn.sock=sock
        path=urllib.parse.urlunsplit(('','',u.path or '/',u.query,''))
        conn.request('GET',path,headers={'User-Agent':'CyberStrikeAI-AssetFingerprint/1.0','Accept':'text/html,application/javascript;q=0.8,*/*;q=0.1','Accept-Encoding':'identity','Connection':'close'})
        r=conn.getresponse()
        headers={k.lower():v for k,v in r.getheaders() if k.lower() in ('server','x-powered-by','content-type','location')}
        parts=[];remaining=65536
        while remaining and time.monotonic()<deadline:
            chunk=r.read1(min(16384,remaining))
            if not chunk:break
            parts.append(chunk);remaining-=len(chunk)
        body=b''.join(parts)
        return r.status,headers,body
    finally:conn.close();sock.close()

def identify(text):
    return {name:[str(i+1) for i,p in enumerate(patterns) if p.search(text)] for name,patterns in PATTERNS.items() if any(p.search(text) for p in patterns)}

def inspect(a,limiter):
    out={'checked_at':now(),'state':'skipped_non_web','technologies':{},'evidence':[],'requests':0}
    try:url=target(a)
    except (ValueError,UnicodeError):return out
    if not url:return out
    out['url']=url;deadline=time.monotonic()+25;pending=[url];seen=set();received=False
    while pending and len(seen)<4 and time.monotonic()<deadline:
        current=pending.pop(0)
        if current in seen:continue
        seen.add(current);out['requests']+=1
        try:status,headers,body=fetch(current,limiter,deadline)
        except Exception as err:
            out['error']=type(err).__name__
            if isinstance(err,OSError):out['error_code']=getattr(err,'winerror',None) or err.errno
            continue
        received=True;out['status_code']=status
        text=body.decode('utf8',errors='replace')
        signals='\n'.join(k+': '+v for k,v in headers.items() if k in ('server','x-powered-by'))+'\n'+text
        matched=identify(signals)
        for name,rule_ids in matched.items():out['technologies'].setdefault(name,[]).extend(rule_ids)
        # Only hashes and matched rule IDs are retained; never response bodies/cookies/tokens.
        out['evidence'].append({'path':urllib.parse.urlsplit(current).path,'status':status,'sha256':hashlib.sha256(body).hexdigest(),'bytes_read':len(body),'server':headers.get('server','')[:150],'rules':matched})
        if status in (301,302,303,307,308):
            dest=urllib.parse.urljoin(current,headers.get('location',''))
            d,s=urllib.parse.urlsplit(dest),urllib.parse.urlsplit(current)
            if d.hostname==s.hostname and not d.username and not d.password and (same_origin(current,dest) or (s.scheme=='http' and d.scheme=='https' and (d.port or 443)==443)):
                pending.insert(0,dest)
            else:out['redirect_out_of_scope']=True
        elif 'html' in headers.get('content-type','').lower():
            parser=LimitedHTML()
            try:parser.feed(text)
            except Exception:continue
            out['title']=re.sub(r'[\x00-\x1f]',' ',parser.title)
            for src in parser.scripts:
                dest=urllib.parse.urljoin(current,src)
                if same_origin(current,dest) and urllib.parse.urlsplit(dest).path.lower().endswith('.js'):
                    pending.append(dest)
    out['state']='identified' if out['technologies'] else ('reachable_no_match' if received else 'unreachable')
    return out

def quote(x):return "'"+str(x).replace("'","''")+"'"

def persist(rows):
    if not rows:return
    states={'identified':'已识别','reachable_no_match':'未命中','unreachable':'无法访问','skipped_non_web':'非Web跳过'}
    changes=[]
    for asset_id,r in rows:
        tags=['指纹状态:'+states[r['state']]]+['指纹:active/'+x for x in sorted(r['technologies'])]
        changes.append('UPDATE assets SET tags_json=(SELECT coalesce(jsonb_agg(t),\'[]\'::jsonb)::text FROM (SELECT value AS t FROM jsonb_array_elements(tags_json::jsonb) WHERE value #>> \'{}\' NOT LIKE \'指纹状态:%\' AND value #>> \'{}\' NOT LIKE \'指纹:active/%\' UNION ALL SELECT value FROM jsonb_array_elements('+quote(json.dumps(tags,ensure_ascii=False))+'::jsonb)) s) WHERE id='+quote(asset_id)+';')
    db_sql("BEGIN; SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='30s';\n"+'\n'.join(changes)+'\nCOMMIT;')

def run_batch(job,batch):
    c=connect(job)
    total=c.execute('SELECT count(*) FROM items').fetchone()[0]
    if not 0<=batch<(total+BATCH-1)//BATCH:raise ValueError('Batch outside prepared snapshot')
    # OS-held lock is released on cancellation/crash; repeated calls resume saved results.
    lock_path=job_path(job)/('batch-'+str(batch)+'.lock')
    with open(lock_path,'a+b') as lock:
        if os.name=='nt':
            import msvcrt
            lock.seek(0);lock.write(b'0');lock.flush();lock.seek(0)
            msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        rows=c.execute('SELECT seq,asset_id,payload,result,applied FROM items WHERE seq>=? AND seq<?',(batch*BATCH,(batch+1)*BATCH)).fetchall()
        limiter=RateLimit()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures={pool.submit(inspect,json.loads(payload),limiter):(seq,asset_id) for seq,asset_id,payload,result,applied in rows if result is None}
            for done,f in enumerate(concurrent.futures.as_completed(futures),1):
                seq,asset_id=futures[f];r=f.result()
                c.execute('UPDATE items SET result=? WHERE seq=?',(json.dumps(r,ensure_ascii=False),seq));c.commit()
                if done%10==0:print(json.dumps({'batch':batch,'checked':done,'scheduled':len(futures)}),flush=True)
        pending=[(asset_id,json.loads(result)) for asset_id,result in c.execute('SELECT asset_id,result FROM items WHERE seq>=? AND seq<? AND applied=0 AND result IS NOT NULL',(batch*BATCH,(batch+1)*BATCH))]
        persist(pending)
        c.execute('UPDATE items SET applied=1 WHERE seq>=? AND seq<? AND result IS NOT NULL',(batch*BATCH,(batch+1)*BATCH));c.commit()
    values=[json.loads(r[0]) for r in c.execute('SELECT result FROM items WHERE seq>=? AND seq<?',(batch*BATCH,(batch+1)*BATCH))]
    result={'job':job,'batch':batch,'processed':len(values),'states':dict(collections.Counter(r['state'] for r in values)),'technologies':dict(collections.Counter(t for r in values for t in r['technologies'])),'applied_total':c.execute('SELECT count(*) FROM items WHERE applied=1').fetchone()[0],'total':total}
    c.close();return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--job',required=True)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--batch',type=int);mode.add_argument('--prepare',action='store_true');mode.add_argument('--asset-ids')
    a=p.parse_args()
    result=run_selection(a.job,a.asset_ids) if a.asset_ids is not None else (prepare(a.job) if a.prepare else run_batch(a.job,a.batch))
    print(json.dumps(result,ensure_ascii=False))
