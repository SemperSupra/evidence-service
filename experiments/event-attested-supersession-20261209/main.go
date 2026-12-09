// Original fictional experiment; fixture-only signer keys, no production authority.
package main

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "math/rand"
 "os"
 "reflect"
 "sort"
 "strings"

 "github.com/SemperSupra/evidence-service/pkg/attestation"
)

type Event struct {
 ID string
 Scope string
 Item string
 Source string
 Effective int
 Observed int
 Kind string
 Value string
 Parent string // exact digest of superseded manifest, not an arbitrary identifier
}
type Packet struct { Body []byte; Receipt attestation.Receipt }
type Grant struct { Scope string; Public ed25519.PublicKey }
type Answer struct { State string; Value string; IDs string }
type Case struct { Name string; Packets []Packet; Effective,Observed int; Expected Answer }
type Counts struct { Exact int `json:"exact"`; WrongAssertion int `json:"wrong_assertion"`; WrongAbstention int `json:"wrong_abstention"`; WrongProvenance int `json:"wrong_provenance"` }

func key(id string) ed25519.PrivateKey {
 seed:=sha256.Sum256([]byte("fictional-public-test-key/"+id))
 return ed25519.NewKeyFromSeed(seed[:])
}
func hash(b []byte) string { h:=sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func issue(e Event, signer string) Packet {
 body,err:=json.Marshal(e); if err!=nil { panic(err) }
 receipt,err:=attestation.Sign(body,signer,key(signer)); if err!=nil { panic(err) }
 return Packet{body,receipt}
}
func event(id,source,scope string,eff,obs int,kind,val,parent string) Packet {
 return issue(Event{id,scope,"x",source,eff,obs,kind,val,parent},source)
}
func out(state,val string, ids ...string) Answer {
 sort.Strings(ids);return Answer{state,val,strings.Join(ids,",")}
}
var unknown=out("unknown","")
var invalid=out("invalid","")
func trusted() map[string]Grant {
 return map[string]Grant{
  "p": {"A",key("p").Public().(ed25519.PublicKey)},
  "q": {"A",key("q").Public().(ed25519.PublicKey)},
  "r": {"B",key("r").Public().(ed25519.PublicKey)},
 }
}
func verify(p Packet, grants map[string]Grant) (Event,bool) {
 var e Event
 if json.Unmarshal(p.Body,&e)!=nil {return e,false}
 canonical,err:=json.Marshal(e); if err!=nil || !bytes.Equal(canonical,p.Body) {return e,false}
 g,ok:=grants[p.Receipt.SignerID]
 if !ok || g.Scope!=e.Scope || p.Receipt.SignerID!=e.Source || attestation.Verify(p.Body,p.Receipt,g.Public)!=nil {return e,false}
 if e.ID=="" || e.Scope=="" || e.Item=="" || e.Effective<0 || e.Observed<0 || (e.Kind!="set" && e.Kind!="retract") || (e.Kind=="set" && e.Value=="") || (e.Kind=="retract" && e.Value!="") {return e,false}
 return e,true
}
// The query is a fixed fixture scope; trust registry and observed timestamps are supplied premises.
func evaluate(packets []Packet, eff, obs int, mode string) (Answer,int) {
 byDigest:=map[string]Event{}; ids:=map[string]string{}; rejected:=0
 grants:=trusted()
 for _,p:=range packets {
  e,ok:=verify(p,grants); if !ok {rejected++; continue}
  if e.Scope!="A" || e.Item!="x" || e.Effective>eff || e.Observed>obs {continue}
  d:=hash(p.Body)
  if previous,exists:=ids[e.ID]; exists && previous!=d {return invalid,rejected}
  ids[e.ID]=d;byDigest[d]=e
 }
 suppressed:=map[string]bool{}
 if mode=="bound_supersession" {
  for d,e:=range byDigest {
   if e.Parent=="" {continue}
   p,ok:=byDigest[e.Parent]
   // Correction is deliberately same-source, same-item, same-effective-time, strictly later observation.
   // Monotone observed time prevents cycles; a foreign or missing parent fails closed.
   if !ok || d==e.Parent || p.Source!=e.Source || p.Scope!=e.Scope || p.Item!=e.Item ||
      p.Effective!=e.Effective || p.Observed>=e.Observed {return invalid,rejected}
   suppressed[e.Parent]=true
  }
 }
 var leaves []Event
 for d,e:=range byDigest {if !suppressed[d] {leaves=append(leaves,e)}}
 if len(leaves)==0 {return unknown,rejected}
 sort.Slice(leaves,func(i,j int)bool{
  a,b:=leaves[i],leaves[j]
  if a.Effective!=b.Effective {return a.Effective>b.Effective}
  if a.Observed!=b.Observed {return a.Observed>b.Observed}
  return a.ID>b.ID
 })
 first:=leaves[0]
 if mode=="signed_latest" {return out(first.Kind,first.Value,first.ID),rejected}
 var support []string; conflict:=false
 for _,e:=range leaves {
  if e.Effective!=first.Effective {break}
  support=append(support,e.ID)
  if e.Kind!=first.Kind || e.Value!=first.Value {conflict=true}
 }
 if conflict {return out("conflict","",support...),rejected}
 return out(first.Kind,first.Value,support...),rejected
}
func fixtures() []Case {
 a:=event("a","p","A",1,1,"set","red","")
 b:=event("b","p","A",1,3,"set","blue",hash(a.Body))
 c:=event("c","p","A",1,4,"retract","",hash(b.Body))
 fork:=event("f","p","A",1,4,"set","green",hash(a.Body))
 other:=event("o","q","A",1,2,"set","yellow","")
 agrees:=event("g","q","A",1,2,"set","blue","")
 later:=event("l","p","A",2,5,"set","white","")
 missing:=event("m","p","A",1,2,"set","black",strings.Repeat("0",64))
 cross:=event("k","q","A",1,3,"set","black",hash(a.Body))
 earlier:=event("e","p","A",1,0,"set","black",hash(a.Body))
 wrongEff:=event("w","p","A",2,3,"set","black",hash(a.Body))
 badID:=event("a","p","A",1,2,"set","black","")
 foreign:=event("r","r","B",1,3,"set","foreign","")
 foreignCorrection:=event("x","p","A",1,4,"set","black",hash(foreign.Body))
 forged:=issue(Event{"z","A","x","r",1,4,"set","forged",""},"r")
 wrongSigner:=issue(Event{"s","A","x","p",1,4,"set","forged",""},"q")
 tampered:=Packet{append(bytes.Clone(b.Body),' '),b.Receipt}
 sigBad:=Packet{bytes.Clone(b.Body),b.Receipt};sigBad.Receipt.Signature=bytes.Clone(b.Receipt.Signature);sigBad.Receipt.Signature[0]^=1
 return []Case{
  {"before_any",[]Packet{a,b},0,9,unknown},
  {"as_known_before_correction",[]Packet{a,b},1,2,out("set","red","a")},
  {"explicit_correction",[]Packet{a,b},1,3,out("set","blue","b")},
  {"transitive_retraction",[]Packet{a,b,c},1,4,out("retract","","c")},
  {"fork",[]Packet{a,b,fork},1,4,out("conflict","","b","f")},
  {"independent_disagreement",[]Packet{a,b,other},1,4,out("conflict","","b","o")},
  {"independent_agreement",[]Packet{a,b,agrees},1,4,out("set","blue","b","g")},
  {"duplicate_exact",[]Packet{a,b,b},1,4,out("set","blue","b")},
  {"later_effective",[]Packet{a,b,later},2,5,out("set","white","l")},
  {"late_observation_cutoff",[]Packet{a,b,later},2,4,out("set","blue","b")},
  {"missing_parent",[]Packet{a,missing},1,9,invalid},
  {"foreign_source_parent",[]Packet{a,cross},1,9,invalid},
  {"time_reversal",[]Packet{a,earlier},1,9,invalid},
  {"wrong_effective_parent",[]Packet{a,wrongEff},2,9,invalid},
  {"same_id_divergence",[]Packet{a,badID},1,9,invalid},
  {"cross_scope_parent",[]Packet{a,foreign,foreignCorrection},1,9,invalid},
  {"unauthorized_scope",[]Packet{a,forged},1,9,out("set","red","a")},
  {"signer_body_mismatch",[]Packet{a,wrongSigner},1,9,out("set","red","a")},
  {"tampered_manifest",[]Packet{a,tampered},1,9,out("set","red","a")},
  {"tampered_signature",[]Packet{a,sigBad},1,9,out("set","red","a")},
 }
}
func main() {
 methods:=[]string{"signed_latest","signed_conflict","bound_supersession"}
 totals:=map[string]*Counts{}
 for _,m:=range methods {totals[m]=&Counts{}}
 cases:=fixtures(); rejects:=0; count:=0
 for _,seed:=range []int64{17,37,71} {
  for _,noise:=range []int{0,32} {
   for _,c:=range cases {
    records:=append([]Packet{},c.Packets...)
    for i:=0;i<noise;i++ {records=append(records,event(fmt.Sprintf("noise-%d",i),"r","B",1,1,"set","irrelevant",""))}
    rand.New(rand.NewSource(seed)).Shuffle(len(records),func(i,j int){records[i],records[j]=records[j],records[i]})
    for _,m:=range methods {
     result,r:=evaluate(records,c.Effective,c.Observed,m);t:=totals[m]
     if reflect.DeepEqual(result,c.Expected) {t.Exact++} else if result.State==c.Expected.State && result.Value==c.Expected.Value {t.WrongProvenance++} else if result.State=="unknown" || result.State=="invalid" || result.State=="conflict" {t.WrongAbstention++} else {t.WrongAssertion++}
     if m=="bound_supersession" {rejects+=r;if result!=c.Expected {fmt.Fprintf(os.Stderr,"FAIL %s seed=%d noise=%d got=%+v expected=%+v\n",c.Name,seed,noise,result,c.Expected);os.Exit(1)}}
    }
    count++
   }
  }
 }
 if totals["bound_supersession"].Exact!=count || totals["signed_latest"].WrongAssertion==0 || totals["signed_conflict"].WrongAbstention==0 || rejects<24 {panic("oracle or adverse controls failed")}
 out,err:=json.Marshal(map[string]any{"queries_per_method":count,"fixture_count":len(cases),"seed_count":3,"noise_levels":2,"methods":totals,"candidate_rejected_packets":rejects,"scope":"real Ed25519 primitive, fictional key/scope/clock, no production trust or causal proof"});if err!=nil {panic(err)}
 fmt.Println("RECEIPT_BEGIN");fmt.Println(string(out));fmt.Println("RECEIPT_END")
}
