import { h } from "./dom";
import type { ActionTarget } from "./flows";
import { visibleText } from "./format";

export interface HostInfo {
  id: string;
  name: string;
  address: string;
  class: "agent" | "owner-device";
  enrolled_at: string;
  not_before: string;
  not_after: string;
  last_request_at: string | null;
  revoked_at: string | null;
}

export interface UpdateView {
  current: string; commit: string; status: string; error: string;
  /** github: the manifest every installation checks. second: the configured second source's
   * manifest, absent without one. sources: how many published manifests the record holds. */
  candidate: { version: string; commit: string; github: Record<string,string>|null; second?: Record<string,string>|null; sources?: number };
  /** The published sources compared, by name: "GitHub", "second source (HOST)". */
  sources?: string[] | null;
  stat: string; diff: string;
  /** Changed files git takes for binary on either side (a NUL byte is enough, and a shell
   * still runs such a script). shown: the file's change is in diff as text, and those files
   * come first in diff, in this order; otherwise it is an image, listed by size only. */
  binary?: BinaryChange[] | null;
}
export interface BinaryChange { path: string; was: BinarySide; now: BinarySide; shown: boolean }
type BinarySide = 'text' | 'binary' | 'absent';
/** One side text, the other binary: what a real image or archive never does. */
const flipped=(b:BinaryChange)=>(b.was==='text'&&b.now==='binary')||(b.was==='binary'&&b.now==='text');
const sideWords=(b:BinaryChange)=>b.was==='absent'?'new file, binary':b.now==='absent'?'removed, was binary':b.was===b.now?'binary before and now':`was ${b.was}, now ${b.now}`;
const assets = ['aqmasd-linux-arm64','aqmas-linux-arm64','aqmas-linux-amd64','aqmas-darwin-arm64'] as const;
export function updateCard(view: UpdateView,approve:(target:ActionTarget)=>void) {
  const c=view.candidate, g=c.github??{}, two=!!c.second, f=c.second??{};
  const count=two?2:1;
  const names=view.sources?.length===count?view.sources:(two?['GitHub','the second source']:['GitHub']);
  // The count shown comes from the manifests themselves: one source needs GitHub's complete
  // manifest, two need both and identical.
  const show=(s:string)=>s.split('\n').map(line=>visibleText(line)).join('\n');
  const match=assets.every(a=>/^[a-f0-9]{64}$/.test(g[a]??'')&&(!two||f[a]===g[a]));
  const compared=count===1
    ? 'Compared 1 published source: GitHub. This machine rebuilds the release from source and installs it only if its own build has these hashes.'
    : `Compared 2 published sources: ${names.join(' and ')}. They agree. This machine rebuilds the release from source and installs it only if its own build has the same hashes.`;
  // Files git takes for binary are named above the diff, outside its collapsed blocks: first
  // the ones that changed between text and binary, whose blocks are also open.
  const bin=view.binary??[], shown=bin.filter(b=>b.shown), flips=bin.filter(flipped), plain=shown.filter(b=>!flipped(b)), images=bin.length-shown.length;
  const files=(items:BinaryChange[])=>h('ul',null,...items.map(b=>h('li',null,h('bdi',{class:'mono'},show(b.path)),` (${sideWords(b)})`)));
  const binaryNotes=[
    flips.length>0 && h('div',{class:'warn','data-binary':'flipped'},h('p',{class:'risk'},'Changed between text and binary'),
      h('p',null,'git treats these files as text in one of the two releases and as binary in the other (one NUL byte is enough). A shell still runs such a file. Their changes are at the top of the diff below, opened, as text: bytes that are not printable are written as escapes such as \\x00. Read them before you approve.'),files(flips)),
    plain.length>0 && h('div',{class:'warn','data-binary':'shown'},h('p',null,'Binary files that are not images'),
      h('p',null,'Their changes are in the diff below as text: bytes that are not printable are written as escapes such as \\x00.'),files(plain)),
    images>0 && h('p',{'data-binary':'images'},`${images} image${images===1?'':'s'} changed: listed by size, contents not shown.`),
  ];
  const blocks=view.diff.split(/^(?=diff --git )/m).filter(Boolean).map(p=>{
    // A plain path heads its block exactly like this; git quotes any other, and such a
    // block stays closed (it is still among the first, and its file is named above).
    const head=p.split('\n')[0]!, b=shown.find(x=>head===`diff --git a/${x.path} b/${x.path}`), flip=!!b&&flipped(b);
    return h('details',{open:flip,'data-binary':b?(flip?'flipped':'shown'):undefined},h('summary',null,show(head)),h('pre',null,show(p)));
  });
  // Shown inside the “Upgrade aqmas” card of Settings → Setup.
  return h('div',{class:'update'},h('p',null,`Running ${view.current} (${view.commit})`),
    view.status && h('p',null,show(view.status)),view.error && h('p',{role:'status'},show(view.error)),
    c.version ? [h('h3',null,`Available: ${c.version} (${c.commit})`),h('p',{'data-sources':String(count)},match?compared:'Release hashes disagree or are unavailable'),
      ...assets.map(a=>h('details',null,h('summary',null,a),h('pre',null,`GitHub: ${g[a]??'unavailable'}`+(two?`\nSecond: ${f[a]??'unavailable'}`:'')))),
      ...binaryNotes,h('pre',null,show(view.stat)), ...blocks,
      match && !view.error && h('button',{type:'button',class:'btn approve',on:{click:()=>approve({object:'update',id:c.commit,facts:{
        from_version:view.current,from_commit:view.commit,to_version:c.version,to_commit:c.commit,daemon_sha256:g[assets[0]]!,linux_arm64_sha256:g[assets[1]]!,linux_amd64_sha256:g[assets[2]]!,darwin_arm64_sha256:g[assets[3]]!,
      }})}},'Approve update…')] : h('p',null,'No verified update available.'));
}

export function hostCard(host: HostInfo, revoke: (target: ActionTarget) => void) {
  const row = (key: string, value: string) => [h("dt", null, key), h("dd", null, h("bdi", null, visibleText(value)))];
  return h(
    "article",
    { class: "card" },
    h("h3", null, h("bdi", null, visibleText(host.name))),
    h(
      "dl",
      { class: "facts" },
      row("Class", host.class),
      row("Enrolled from", host.address),
      row("Enrollment", host.id),
      row("Enrolled at", host.enrolled_at),
      row("Certificate valid from", host.not_before),
      row("Certificate valid until", host.not_after),
      row("Last access request", host.last_request_at ?? "Never"),
      row("Revoked", host.revoked_at ?? "No"),
    ),
    !host.revoked_at &&
      h(
        "button",
        {
          class: "btn deny",
          type: "button",
          on: {
            click: () =>
              revoke({ object: "host", id: host.id, facts: { requesting_host: host.name, class: host.class, address: host.address } }),
          },
        },
        "Revoke host…",
      ),
  );
}
