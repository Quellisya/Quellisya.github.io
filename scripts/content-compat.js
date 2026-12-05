'use strict';

/**
 * NexT -> Butterfly 标签兼容层。
 *
 * 文章正文沿用了 NexT 的写法：
 *   - {% label danger@失败 %}
 *   - {% note info **Q1：...** %}...{% endnote %}  （可折叠问答）
 *   - {% note think **思考 01｜...** %}...{% endnote %}  （思考题，可折叠答案）
 *
 * 在 Hexo 解析完代码区以后处理旧标签，保留 Butterfly 原生标签的行为。
 */

const NOTE_TYPES = new Set(['primary', 'info', 'success', 'warning', 'danger', 'default', 'think']);
const NATIVE_NOTE_OPTIONS = /^(?:flat|modern|simple|disabled|no-icon|fa(?:[brs]|-[\w-]+)?)$/;

function renderNote(args, content) {
  const [noteType, ...titleParts] = args;
  const type = NOTE_TYPES.has(noteType) ? noteType : 'info';
  const title = titleParts.join(' ');
  const renderedTitle = hexo.render.renderSync({ text: title, engine: 'markdown' });
  const renderedContent = hexo.render.renderSync({ text: content, engine: 'markdown' });

  return `<details class="note nx-note ${type}">
<summary>${renderedTitle}</summary>
<div class="nx-note__body">${renderedContent}</div>
</details>`;
}

hexo.extend.tag.register('notedetails', renderNote, { ends: true });

hexo.extend.filter.register('after_init', function() {
  if (hexo.config.theme !== 'butterfly') return;

  const tags = hexo.extend.tag;
  const note = tags.env.getExtension('note').fn;
  const label = tags.env.getExtension('label').fn;

  tags.register('note', function(args, content) {
    const [type, ...title] = args;
    if (NOTE_TYPES.has(type) && title.some(part => !NATIVE_NOTE_OPTIONS.test(part))) {
      return renderNote(args, content);
    }
    return note.call(this, args, content);
  }, { ends: true });

  tags.register('label', function(args, content) {
    const legacy = /^([a-zA-Z-]+)@(.+)$/.exec(args.join(' '));
    return label.call(this, legacy ? [legacy[2].trim(), legacy[1]] : args, content);
  });
});
