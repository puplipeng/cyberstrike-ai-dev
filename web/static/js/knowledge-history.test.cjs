const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('web/static/js/knowledge.js', 'utf8');
function context() {
    const ctx = { window: {addEventListener() {}}, document: {addEventListener() {},getElementById(){return {}; }}, console,
        escapeHtml: s => String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;') };
    vm.createContext(ctx);
    vm.runInContext(source, ctx);
    ctx.escapeHtml = s => String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
    return ctx;
}
test('history renders actual snapshots, scores and routing without executing document markup', () => {
    const ctx = context();
    const html = ctx.renderRetrievalSnapshot({version:1, effectiveRiskType:'HZero平台知识', routingReason:'category_identifier',matches:[
        {title:'HZero指南',category:'HZero平台知识',chunkIndex:7,similarity:0.848,chunkText:'实际片段\n<script>alert(1)</script>'}
    ]});
    assert.match(html,/84\.80%/);
    assert.match(html,/片段 8/);
    assert.match(html,/框架标识匹配/);
    assert.match(html,/实际片段\n&lt;script&gt;/);
    assert.doesNotMatch(html,/<script>/);
});
test('snapshot details do not fetch current document content', async () => {
    const ctx = context();
    vm.runInContext(`retrievalLogsData = [{snapshot:{version:1,matches:[]},retrievedItems:['deleted-document']}];`,ctx);
    ctx.apiFetch = () => {throw new Error('must not fetch document');};
    let displayed=false;
    ctx.showRetrievalLogDetailsModal=()=>{displayed=true;};
    await ctx.showRetrievalLogDetails(0);
    assert.equal(displayed,true);
    assert.match(ctx.renderRetrievalSnapshot({matches:[],routingReason:'global'}),/本次未返回知识片段/);
});
test('legacy history still loads document preview and clearly labels its limitation', async () => {
    const ctx = context();
    vm.runInContext(`retrievalLogsData = [{retrievedItems:['old-id']}];`,ctx);
    let fetched='';
    ctx.apiFetch=async url=>{fetched=url;return {ok:true,json:async()=>({title:'current document'})};};
    let details;
    ctx.showRetrievalLogDetailsModal=(_log,items)=>{details=items;};
    await ctx.showRetrievalLogDetails(0);
    assert.equal(fetched,'/api/knowledge/items/old-id');
    assert.equal(details[0].title,'current document');
    assert.match(source,/旧记录未保存当时命中片段/);
});

test('snapshot modal counts returned documents without fetching document previews', () => {
    const ctx = context();
    const content = {};
    ctx.document.getElementById = () => content;
    ctx.openAppModal = () => {};
    ctx.deferModalContent = fn => fn();
    ctx.getTimeAgo = () => 'now';
    ctx.formatTime = () => 'timestamp';
    ctx.showRetrievalLogDetailsModal({retrievedItems:['one'],snapshot:{version:1,matches:[]}},[]);
    assert.match(content.innerHTML,/检索到的知识项 \(1\)/);
    assert.doesNotMatch(content.innerHTML,/检索到的知识项 \(0\)/);
});
