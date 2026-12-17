// Ordered wire schema of organisations.Plan. Objects have exactly these keys;
// '?' denotes Go omitempty; '[T]' is a list. Only declared lists/maps accept
// null (nil Go slices/maps). Render leaf values without interpreting markup.
type Shape = string | { [key:string]: Shape };
const named={id:'s',slug:'s',title:'s'};
const target={Aliases:'[s]',Name:'s',Address:'s',Port:'n',Users:'[s]',HostKey:'s',PrincipalOverride:'s',ForgejoUser:'s',MaxTTLSeconds:'n',HighRisk:'b','SourceAddress?':'b','ExecHelper?':'s','ExecCAFile?':'s','ExecStateDir?':'s','ExecHelperUserOwned?':'b'};
const ttl={OwnerMaxSeconds:'n',OwnerMaxStandingHours:'n',DefaultSeconds:'n',MaxSeconds:'n',MinSeconds:'n',PendingExpirySeconds:'n',EnrollmentExpirySeconds:'n',MaxStandingHours:'n','RuleMaxHours?':'n','SigningRulePerHour?':'n','AutoApprovalHours?':'n'};
const cf={Enabled:'b',APIBase:'s',AllowInsecureAPIBase:'b',AccountID:'s',ProxyTokenCredential:'s',ProxyTokenFile:'s',MinterTokenCredential:'s',MinterTokenFile:'s',TokenIPCondition:'[s]',SnapshotDir:'s',SnapshotRetentionDays:'n',RatePerMinute:'n',WriteRatePerMinute:'n',MaxBodyBytes:'n',UploadMaxBodyBytes:'n',ProtectedAccessHostnames:'[s]',TraefikOrigin:'s',TraefikPlainOrigins:'[s]',ProtectedDNSNames:'[s]',EmailForwardAllow:'[s]',WorkerBindings:'[worker]',Zones:'[cfObj]',Tunnels:'[cfObj]',D1Databases:'[cfObj]',Scopes:'overrides','Deny?':'[s]','DenyPreset?':'s','ExactCallOnly?':'[s]','NoBuiltinExactCallOnly?':'b','AdminGuardRails?':'b','ExactCallOnlyShapes?':'b','GuardsNotRequestable?':'[s]'};
const defs: Record<string,Shape>={
 service:{...named,sets:'[set]'},set:{...named,kind:'s','ssh_target?':target},worker:{Script:'s',PagesProject:'s',Allow:'[s]'},cfObj:{Name:'s',ID:'s'},override:{Disabled:'b',MaxTTLSeconds:'n',DefaultTTL:'n',NoAutoApprove:'b',NoStanding:'b',NoTokenMode:'b',ExtraDeny:'[s]'},
 scope:{name:'s',title:'s',description:'s',params:'[param]',risk:'s',auto_approve:'b',standing_allowed:'b',modes:'[s]',default_ttl_seconds:'n',max_ttl_seconds:'n'},param:{key:'s',required:'b','values?':'[s]'},
 host:{host_id:'n',enrollment_id:'s',certificate_sha256:'s',name:'s',class:'s',not_after_ms:'n'},out:{grant_id:'s',host_id:'n',kind:'s',not_after_ms:'n','child_id?':'s'},
};
const plan={source_schema:'n',organisation:named,owner_approver:named,owner_webauthn_id_hex:'s',owner_passkeys:'[s]',ssh_ca_fingerprint:'s',tls_ca_pin:'s',approval_origin:'s',legacy_ttl_policy:ttl,services:'[service]','cloudflare_public_config?':cf,'effective_cf_scopes?':'[scope]','disabled_token_templates?':'[s]',public_config_sha256:'s',admit_to_personal_only:'[host]',retire:{expire_requests:'[s]',expire_enrollments:'[s]',revoke_grants:'[s]',revoke_standing:'[s]',outstanding_certificates_and_unverified_children:'[out]',preserve_grant_high_water:'n',expire_challenges:'s',legacy_history:'s'}};

export function planRows(text:string,id:string):Array<[string,string]>{
 if(new TextEncoder().encode(text).length>131072)throw Error('oversize cutover plan');const p=JSON.parse(text);if(p.source_schema!==5||p.organisation?.id!==id||p.organisation?.slug!=='personal')throw Error('unexpected cutover');
 return typedRows(text,plan);
}
const node={id:'s',slug:'s',title:'s',revision:'n'};
const pol={default_seconds:'n',soft_cap_seconds:'n',indefinite:'b',standing_default_seconds:'n',standing_soft_cap_seconds:'n',standing_indefinite:'b','discovery?':'b','deny_get?':'b'};
defs.adminService={...node,provider:'s',sets:'[adminSet]'};defs.adminSet={...node,kind:'s',archived:'b'};
defs.rule={set_id:'s',scope:'s',auto:'b',standing:'b',relax_proxy_duration:'b'};
defs.auto={set_id:'s',scope:'s',mode:'s',restrictions:'s',max_seconds:'n'};
const changeShapes:Record<string,Shape>={organisation:{owner_id:'s',organisation:node,new_policy:pol,result_revision:'n'},service:{owner_id:'s',organisation:node,service:node,kind:'s',result_revision:'n'},credential_set:{owner_id:'s',organisation:node,service:node,set:node,kind:'s',result_revision:'n'},org_policy:{owner_id:'s',organisation:node,old_policy:pol,new_policy:pol,old_rules:'[rule]',new_rules:'[rule]',result_revision:'n'},org_host:{owner_id:'s',organisation:node,host:{row_id:'n',enrollment:'s',name:'s',fingerprint:'s',class:'s',active:'b',generation:'n'},result_revision:'n',auto_access:'[auto]'}};
// Organisation requests (docs/API.md "Organisation requests"): the record the owner signs, and
// the plan of each action, in the declaration order of api.OrgRequestRecord and its plans.
const orgRequestRecord={id:'s',ref:'s',host:'s',address:'s',slug:'s',title:'s',create:'b'};
const orgRequestShapes:Record<string,Shape>={
 create:{owner_id:'s',request:orgRequestRecord,organisation:node,new_policy:pol,result_revision:'n',host:{row_id:'n',enrollment:'s',name:'s',fingerprint:'s',class:'s',active:'b',generation:'n'},admission_generation:'n',auto_access:'[auto]','scope_key?':{credential_id:'s',salt:'s',public:'s'}},
 deny:{owner_id:'s',request:orgRequestRecord},
};
// The settings of organisation requests (object org_request_settings): api.OrgRequestSettingsPlan.
const orgRequestSettings={hosts_see_org_names:'b','default_policy?':pol};
/** The rows of an org_request_settings plan; throws unless it is exactly that record, as Go encodes it. */
export function orgRequestSettingsRows(text:string){return typedRows(text,{owner_id:'s',old:orgRequestSettings,new:orgRequestSettings,result_revision:'n'});}
/** The rows of an org_request plan; throws unless it has exactly the action's fields, in order, encoded as Go encodes them. */
export function orgRequestRows(text:string,action:string){if(!Object.hasOwn(orgRequestShapes,action))throw Error('unknown organisation request action');return typedRows(text,orgRequestShapes[action]!);}
/** The admission an enrolment approval carries when it also admits the host (decision
 * 261210-160000-01): the org_host admit change without its host, result revision 1. */
export function joinAdmitRows(text:string){const rows=typedRows(text,{owner_id:'s',organisation:node,result_revision:'n',auto_access:'[auto]',admitted_services:'[adminService]'});if(JSON.parse(text).result_revision!==1)throw Error('a new host is admitted at revision 1');return rows;}
export function catalogueRows(text:string,object:string){if(!Object.hasOwn(changeShapes,object))throw Error('unknown catalogue object');return typedRows(text,object==='org_host'?{...(changeShapes.org_host as Record<string,Shape>),admitted_services:'[adminService]'}:changeShapes[object]!);}
function typedRows(text:string,shape:Shape):Array<[string,string]>{const p=JSON.parse(text);
 const rows:Array<[string,string]>=[];function walk(v:unknown,shape:Shape,path:string){const bad=()=>{throw Error(`unrecognised migration field at ${path}`)};
  if(typeof shape==='string'){
    if(shape==='overrides'){if(v===null)return;if(!v||typeof v!=='object'||Array.isArray(v))return bad();const keys=Object.keys(v);if(keys.join()!==keys.slice().sort().join())return bad();for(const k of keys){if(!/^cf\.[a-z0-9.-]+$/.test(k))return bad();walk((v as Record<string,unknown>)[k],defs.override!,`${path}.${k}`)}return}
    if(shape.startsWith('[')){if(v===null||Array.isArray(v)&&v.length===0){rows.push([path,'none']);return};if(!Array.isArray(v))return bad();v.forEach((e,i)=>walk(e,shape.slice(1,-1),`${path} ${i+1}`));return}
    if(Object.hasOwn(defs,shape)){walk(v,defs[shape]!,path);return}
    if(!(shape==='s' && typeof v==='string'||shape==='n' && Number.isSafeInteger(v)||shape==='b' && typeof v==='boolean'))return bad();rows.push([path,String(v)]);return;
  }
  if(v===null||typeof v!=='object'||Array.isArray(v))return bad();const fields=Object.keys(shape).filter(k=>!k.endsWith('?')||Object.hasOwn(v,k.slice(0,-1)));if(JSON.stringify(fields.map(k=>k.replace(/\?$/,'')))!==JSON.stringify(Object.keys(v)))return bad();for(const key of fields){const k=key.replace(/\?$/,'');walk((v as Record<string,unknown>)[k],shape[key]!,path?`${path} › ${k}`:k)}
 }
 walk(p,shape,'');const encoded=JSON.stringify(p).replace(/[<>&\u2028\u2029]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));if(text!==encoded)throw Error('noncanonical plan');return rows;
}
