// 同一份策略按语句、操作及资源集合对照，不修改原 JSON。
function policyLibrary(api,statementKey,values){
 function ruleKey(s){
  if(!s||typeof s!=='object')return statementKey(s);
  const rule={...s};
  for(const k of ['Action','Resource','NotAction','NotResource'])if(rule[k]!=null)rule[k]=[...new Set(values(rule[k]))].sort();
  return statementKey(rule);
 }
 function indexPolicies(entries,total){
  const index=new Map(),byName=new Map(),aliases=new Map();
  for(const p of entries){
   const keys=p.document.Statement.map(ruleKey).sort();
   const signature=JSON.stringify(keys);
   if(!aliases.has(signature)){
    const match={keys,names:[]};
    aliases.set(signature,match);
    if(!index.has(keys[0]))index.set(keys[0],[]);
    index.get(keys[0]).push(match);
   }
   aliases.get(signature).names.push(p.key);
   byName.set(p.key,p.document.Statement);
  }
  return {index,byName,incomplete:entries.length!==total};
 }
 let currentLibrary;
 async function systemLibrary(catalog){
  const versions=new Map(catalog.filter(p=>p.type==='System').map(p=>[p.key,p.version]));
  if(!versions.size)return indexPolicies([],0);
  const stamp=JSON.stringify([...versions]);
  if(currentLibrary?.stamp!==stamp){
   const promise=api('/api/ram/system-policy-map').then(({entries})=>
    indexPolicies(entries.filter(p=>versions.get(p.key)===p.version),versions.size)
   ).catch(()=>indexPolicies([],versions.size));
   currentLibrary={stamp,promise};
  }
  const snapshot=currentLibrary;
  const lib=await snapshot.promise;
  if(lib.incomplete&&currentLibrary===snapshot)currentLibrary=null;
  return lib;
 }

 return {ruleKey,indexPolicies,systemLibrary};
}
