// Loopback release API, including GitHub's authenticated asset API shape. Serves SHA256SUMS
// and, when they exist beside it, SHA256SUMS.extra, SHA256SUMS.more and the binaries they list.
//
//   bun test/interop/release-source.ts VERSION SUMS     # serve this SHA256SUMS
//   bun test/interop/release-source.ts VERSION @FILE    # serve the SHA256SUMS FILE names
//
// It binds a free port itself (port 0) and prints "release-source: listening on
// http://127.0.0.1:PORT" (test/interop/ports.sh: listening_port). @FILE is read on every
// request, so a test changes what is published, or takes the source down, without a restart
// that would have to bind the same port again (issue #14). While FILE is empty or missing every
// request is answered 503, which the broker treats as it does a source it cannot reach.
import { dirname, join } from "node:path";
import { existsSync, readFileSync } from "node:fs";
const [version,source]=process.argv.slice(2);
if(!version||!source){console.error('usage: release-source.ts VERSION SUMS|@FILE');process.exit(2);}
const sums=()=>{
  if(!source.startsWith('@'))return source;
  try{return readFileSync(source.slice(1),'utf8').trim();}catch{return '';}
};
// SHA256SUMS.extra, SHA256SUMS.more and the builds they list (macOS x86-64, 32-bit ARM Linux)
// are served only where they exist. (uuid() takes up to nine names.)
const names=['SHA256SUMS','aqmas-darwin-arm64','aqmas-linux-amd64','aqmas-linux-arm64','SHA256SUMS.extra','aqmas-darwin-amd64','SHA256SUMS.more','aqmas-linux-arm'];
const uuid=(i:number)=>`00000000-0000-0000-0000-00000000000${i+1}`;
const server=Bun.serve({hostname:'127.0.0.1',port:0, fetch(req){
  const file=sums();
  if(!file)return new Response('release source down',{status:503});
  const path=(n:string)=>n==='SHA256SUMS'?file:join(dirname(file),n);
  const u=new URL(req.url);
  if(u.pathname.endsWith(`/releases/tags/v${version}`))return Response.json({tag_name:`v${version}`,assets:names.filter(n=>existsSync(path(n))).map(n=>({name:n,id:names.indexOf(n)+1,uuid:uuid(names.indexOf(n))}))});
  for(const [i,n] of names.entries())if(u.pathname.endsWith(`/releases/assets/${i+1}`)||u.pathname===`/attachments/${uuid(i)}`)return new Response(Bun.file(path(n)));
  return new Response('',{status:404});
}});
console.log(`release-source: listening on http://127.0.0.1:${server.port}`);
