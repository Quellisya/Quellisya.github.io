'use strict';

const assert = require('node:assert/strict');
const { readFile, mkdtemp, rm, rmdir } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { text } = require('node:stream/consumers');
const { before, after, test } = require('node:test');
const { runInNewContext } = require('node:vm');
const Hexo = require('hexo');
const { JSDOM } = require('jsdom');

const repo = path.resolve(__dirname, '..');
const rip = '2026/11/02/pwn-ctf-rip/';
let site;
let cache;

before(async () => {
  cache = await mkdtemp(path.join(tmpdir(), 'quellisya-test-'));
  site = new Hexo(repo, { output: cache, silent: true });
  await site.init();
  await site.load();
});

after(async () => {
  if (site) await site.exit();
  if (cache) {
    await rm(path.join(cache, 'db.json'), { force: true });
    await rmdir(cache);
  }
});

test('生成的标签路径无大小写冲突，GDB 文章归入已经发布的路径', async () => {
  const routes = site.route.list();
  assert.equal(new Set(routes.map(route => route.toLowerCase())).size, routes.length);
  assert.equal(site.locals.get('tags').findOne({ name: 'gdb' }), undefined);
  const html = await text(site.route.get('tags/GDB/index.html'));
  for (const post of [
    rip, 'pwn-ctf-ciscn-2019-n-1/', 'pwn-ctf-get-started-3dsctf-2016/',
    'pwn-ctf-not-the-same-3dsctf-2016/'
  ]) {
    assert.ok(html.includes(post), `GDB 标签缺少 ${post}`);
  }
});

test('旧式博客标签保留行内和围栏示例，折叠问答与高亮正常', async () => {
  const example = '{% label danger@Example %}';
  const post = await site.post.render('fixture.md', {
    content: [
      '示例 ' + '`' + example + '`', '',
      '{% note info **问答** %}', '',
      '```text', example, '```', '',
      '{% endnote %}', '',
      '{% label success@多个词的 Example %}', '',
      '{% note success simple %}', '原生提示', '{% endnote %}'
    ].join('\n')
  });
  const { window } = new JSDOM(post.content);
  try {
    const doc = window.document;
    assert.equal(doc.querySelector('code').textContent, example);
    assert.equal(doc.querySelector('details summary strong').textContent, '问答');
    assert.equal(doc.querySelector('details .highlight .code .line').textContent, example);
    assert.equal(doc.querySelector('mark.success').textContent, '多个词的 Example');
    assert.equal(doc.querySelector('div.note.success.simple').textContent.trim(), '原生提示');
  } finally {
    window.close();
  }
});

test('最终文章 HTML 会清理不安全元素，并保留摘要锚点和常用排版', async () => {
  const post = await site.post.render('fixture.md', {
    content: [
      '<p><a href="https://example.com" target="_blank">链接</a></p>',
      '', '<!-- more -->', '',
      '<details onclick=""><summary>明细</summary><p style="color: red">正文</p></details>',
      '<script type="application/json">{}</script>'
    ].join('\n')
  });
  const { window } = new JSDOM(post.content);
  try {
    const doc = window.document;
    assert.equal(doc.querySelector('script, [onclick], [style]'), null);
    assert.equal(doc.querySelector('details summary').textContent, '明细');
    assert.equal(doc.querySelector('a').target, '_blank');
    assert.ok(doc.getElementById('more'));
    assert.match(post.excerpt, /链接/);
  } finally {
    window.close();
  }
});

test('站点产物只加载经过完整性校验的外部样式，文章导航仍可用', async () => {
  const html = await text(site.route.get(rip + 'index.html'));
  const { window } = new JSDOM(html);
  try {
    const doc = window.document;
    const externalStyles = doc.querySelectorAll('link[rel="stylesheet"][href^="http"]');
    assert.equal(externalStyles.length, 1);
    assert.match(externalStyles[0].href, /\/font-awesome\/7\.3\.1\/css\/all\.min\.css$/);
    assert.match(externalStyles[0].getAttribute('integrity'), /^sha512-/);
    assert.equal(externalStyles[0].getAttribute('crossorigin'), 'anonymous');
    assert.equal(doc.querySelector('script[src^="http"]'), null);
    assert.ok(doc.querySelector('#article-container > [data-q-guide]'));
    assert.ok(doc.querySelector('#article-container > [data-series-nav]'));
  } finally {
    window.close();
  }
});

test('导航和星图插入时保留文字中的美元符号', async () => {
  const article = '<article id="article-container"><h2 id="sample">示例</h2><p>正文</p></article>';
  const page = {
    layout: 'post', series: '系列 $12', series_order: 1, path: 'current/',
    guide: [{ id: 'sample', name: '名称 $1', heading: '示例' }], content: article
  };
  const posts = [page, {
    series: page.series, series_order: 2, path: 'next/', title: '价格 $12',
    guide: [{ id: 'extra', name: '其他知识点' }]
  }];
  let html = article;
  for (const file of ['series.js', 'guide.js']) {
    const source = await readFile(path.join(repo, 'scripts', file), 'utf8');
    const hexo = {
      config: {},
      locals: { get: key => key === 'posts' ? { toArray: () => posts, filter: () => ({ toArray: () => posts }) } : {} },
      extend: { filter: { register(_event, filter) { html = filter(html, { page }); } } }
    };
    runInNewContext(source, { hexo, require }, { filename: file });
  }
  assert.equal(html.match(/<article/g).length, 1);
  assert.equal(html.match(/<p>正文<\/p>/g).length, 1);
  assert.match(html, /价格 \$12/);
  assert.match(html, /名称 \$1/);
});
