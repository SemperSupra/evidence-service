#!/usr/bin/env python3
"""Bitemporal and multilingual retrieval controls, fictional original data only."""
import json, random, sqlite3, sys, unicodedata

# id, scope, item, effective, observed, kind, value, trusted. Observed time is a fixture premise.
EVENTS=[
(1,"A","x",1,1,"set","red",1),
(2,"A","x",3,3,"set","blue",1),
(3,"A","x",3,4,"set","green",1),
(4,"A","x",4,6,"retract",None,1),
(5,"A","x",5,5,"set","forged",0),
(6,"B","x",5,5,"set","other",1),
(7,"A","x",6,8,"set","gold",1),
(8,"A","x",6,8,"set","gold",1),
(9,"A","y",1,1,"set","white",1),
(10,"A","y",1,2,"retract",None,1),
(11,"A","z",1,3,"set","late",1),
]
# Independently stated oracle includes all support IDs at latest effective time, not an arbitrary tie breaker.
U=("unknown",None,())
C=lambda *ids:("conflict",None,ids)
S=lambda v,*ids:("set",v,ids)
R=lambda *ids:("retract",None,ids)
CASES=[
("A","x",0,9,U),("A","x",1,1,S("red",1)),("A","x",3,3,S("blue",2)),
("A","x",3,4,C(2,3)),("A","x",4,5,C(2,3)),("A","x",4,6,R(4)),
("A","x",5,5,C(2,3)),("A","x",5,6,R(4)),("A","x",6,7,R(4)),
("A","x",6,8,S("gold",7,8)),("B","x",6,8,S("other",6)),
("A","y",1,1,S("white",9)),("A","y",1,2,C(9,10)),
("A","z",1,2,U),("A","z",1,3,S("late",11)),("A","missing",9,9,U),
]
METHODS=("effective_latest","bitemporal_latest","effective_conflict","bitemporal_conflict")

def temporal(seed,noise):
    db=sqlite3.connect(":memory:")
    db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,scope TEXT,item TEXT,effective INTEGER,observed INTEGER,kind TEXT,value TEXT,trusted INTEGER)")
    rows=EVENTS+[(100+i,"Z","x",10+i,10+i,"set","noise",1) for i in range(noise)]
    random.Random(seed).shuffle(rows)
    db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",rows)
    def answer(method,scope,item,eff,obs):
        clause="scope=? AND item=? AND effective<=? AND trusted=1"
        args=[scope,item,eff]
        if method.startswith("bitemporal"):
            clause+=" AND observed<=?"
            args.append(obs)
        got=db.execute("SELECT id,effective,kind,value FROM events WHERE "+clause+" ORDER BY effective DESC,id DESC",args).fetchall()
        if not got:
            return U
        if method.endswith("latest"):
            i,_,kind,value=got[0]
            return kind,value,(i,)
        top=[x for x in got if x[1]==got[0][1]]
        states={(x[2],x[3]) for x in top}
        ids=tuple(sorted(x[0] for x in top))
        if len(states)!=1:
            return "conflict",None,ids
        kind,value=next(iter(states))
        return kind,value,ids
    totals={m:{"exact":0,"wrong_assertion":0,"wrong_abstention":0,"wrong_provenance":0} for m in METHODS}
    for scope,item,eff,obs,truth in CASES:
        for method in METHODS:
            result=answer(method,scope,item,eff,obs)
            bucket=("exact" if result==truth else "wrong_provenance" if result[:2]==truth[:2] else
                    "wrong_abstention" if result[0] in ("unknown","conflict") else "wrong_assertion")
            totals[method][bucket]+=1
    db.close()
    if totals["bitemporal_conflict"]["exact"]!=len(CASES):
        raise RuntimeError("positive oracle failed")
    if not totals["bitemporal_latest"]["wrong_assertion"] or not totals["effective_conflict"]["wrong_assertion"]:
        raise RuntimeError("negative oracle failed")
    return totals

# Alias authority explicitly scoped; text retrieval is discovery only.
ALIASES=[
("A","cotton","cotton","en"),("A","cotton","Baumwolle","de"),("A","cotton","ผ้าฝ้าย","th"),
("A","wool","wool","en"),("A","wool","Wolle","de"),("A","wool","ขนแกะ","th"),
("A","a","Straße","de"),("A","b","STRASSE","de"),
("B","foreign","cotton","en"),("A","silk","ไหม","th"),
]
LEX=[
("A","cotton","en",("cotton",)),("A","COTTON","en",("cotton",)),
("A","Baumwolle","de",("cotton",)),("A","Ｂａｕｍｗｏｌｌｅ","de",("cotton",)),
("A","ผ้าฝ้าย","th",("cotton",)),("A","ผ้า","th",()),
("A","ขนแกะ","th",("wool",)),("A","WOLLE","de",("wool",)),
("A","strasse","de",("a","b")),("A","Straße","de",("a","b")),
("B","cotton","en",("foreign",)),("C","cotton","en",()),
("A","cotton","de",()),("A","ไหม","th",("silk",)),("A","ไหมขาว","th",()),
]
def norm(s):
    return unicodedata.normalize("NFKC",s).casefold()
def multilingual(seed):
    db=sqlite3.connect(":memory:")
    db.execute("CREATE TABLE aliases(scope TEXT,item TEXT,label TEXT,lang TEXT,norm TEXT)")
    rows=list(ALIASES);random.Random(seed).shuffle(rows)
    db.executemany("INSERT INTO aliases VALUES(?,?,?,?,?)",[(*x,norm(x[2])) for x in rows])
    db.execute("CREATE VIRTUAL TABLE idx USING fts5(label,scope UNINDEXED,item UNINDEXED,lang UNINDEXED)")
    db.executemany("INSERT INTO idx VALUES(?,?,?,?)",[(label,scope,item,lang) for scope,item,label,lang in rows])
    methods=("raw_exact","scoped_fts_unicode61","normalized_scoped_alias","normalized_unscoped")
    totals={m:{"exact":0,"false_candidates":0,"missed_candidates":0} for m in methods}
    for scope,q,lang,expected in LEX:
        vals={
          "raw_exact":db.execute("SELECT item FROM aliases WHERE scope=? AND lang=? AND label=?",(scope,lang,q)).fetchall(),
          "scoped_fts_unicode61":db.execute("SELECT item FROM idx WHERE idx MATCH ? AND scope=? AND lang=?",('"'+q.replace('"','""')+'"',scope,lang)).fetchall(),
          "normalized_scoped_alias":db.execute("SELECT item FROM aliases WHERE scope=? AND lang=? AND norm=?",(scope,lang,norm(q))).fetchall(),
          "normalized_unscoped":db.execute("SELECT item FROM aliases WHERE norm=?",(norm(q),)).fetchall(),
        }
        truth=set(expected)
        for method,rows in vals.items():
            found={x[0] for x in rows}
            totals[method]["exact"]+=found==truth
            totals[method]["false_candidates"]+=len(found-truth)
            totals[method]["missed_candidates"]+=len(truth-found)
    db.close()
    if totals["normalized_scoped_alias"]["exact"]!=len(LEX) or not totals["normalized_unscoped"]["false_candidates"]:
        raise RuntimeError("lexical control failed")
    return totals

def sum_results(cells):
    return {m:{k:sum(c[m][k] for c in cells) for k in cells[0][m]} for m in cells[0]}
if __name__=="__main__":
    lane=sys.argv[1]
    if lane=="temporal":
        cells=[temporal(seed,noise) for seed in (11,29,47) for noise in (0,32,128)]
        q=len(CASES)
    elif lane=="lexical":
        cells=[multilingual(seed) for seed in (11,29,47)]
        q=len(LEX)
    else:
        raise ValueError("unknown lane")
    print("RECEIPT_BEGIN")
    print(json.dumps({"lane":lane,"sqlite":sqlite3.sqlite_version,"unicode":unicodedata.unidata_version,
      "cell_count":len(cells),"queries_per_cell":q,"totals":sum_results(cells)},sort_keys=True))
    print("RECEIPT_END")
