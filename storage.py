import sqlite3, json, datetime

def conn(path):
    c=sqlite3.connect(path); c.row_factory=sqlite3.Row; return c

def init_db(path):
    with conn(path) as c: c.execute('''CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,target TEXT NOT NULL,profile TEXT NOT NULL,scope TEXT NOT NULL,authorized INTEGER NOT NULL,status TEXT NOT NULL,started_at TEXT NOT NULL,completed_at TEXT,results TEXT NOT NULL)''')

def create_scan(path,target,profile,scope,authorized,results):
    now=datetime.datetime.now(datetime.timezone.utc).isoformat()
    with conn(path) as c:
        cur=c.execute('INSERT INTO scans(target,profile,scope,authorized,status,started_at,completed_at,results) VALUES(?,?,?,?,?,?,?,?)',(target,profile,scope,int(authorized),'completed',now,now,json.dumps(results)))
        scan_id = cur.lastrowid
    return get_scan(path,scan_id)

def get_scans(path):
    with conn(path) as c: rows=c.execute('SELECT * FROM scans ORDER BY id DESC').fetchall()
    return [pack(r,False) for r in rows]
def get_scan(path,i):
    with conn(path) as c: r=c.execute('SELECT * FROM scans WHERE id=?',(i,)).fetchone()
    return pack(r) if r else None
def pack(r,full=True):
    d=dict(r); d['results']=json.loads(d['results']); d['authorized']=bool(d['authorized']); d['finding_count']=len(d['results'].get('findings',[]))
    if not full: d.pop('results',None)
    return d
