'use strict';

const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

const purifier = createDOMPurify(new JSDOM('').window);
const options = {
  USE_PROFILES: { html: true },
  ADD_ATTR: ['target'],
  FORBID_TAGS: ['style', 'form'],
  FORBID_ATTR: ['style']
};

// 等 Hexo 渲染完标签并提取摘要后，再清理最终将发布的文章 HTML。
hexo.extend.filter.register('after_post_render', function(data) {
  const originalContent = data.content;
  for (const field of ['content', 'excerpt', 'more']) {
    if (typeof data[field] !== 'string' || !data[field]) continue;
    data[field] = field !== 'content' && data[field] === originalContent
      ? data.content
      : purifier.sanitize(data[field], options);
  }
  return data;
}, 20);
