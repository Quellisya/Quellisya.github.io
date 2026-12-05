'use strict';

/**
 * 做题指引：整个系列的知识星图。
 *
 * 每篇文章在 front-matter 里声明自己覆盖的知识点：
 *
 *   guide:
 *     - id: recon
 *       heading: "先把程序看明白"
 *
 * 脚本会收集同一 series 下所有文章的 guide，拼成一张完整知识图：
 *   - 所有知识点都是简约的纯色圆点，按难度从下往上分布；
 *   - 本文覆盖的知识点会发光、闪烁，并连成一条星座；
 *   - 其他知识点会缓慢漂浮，点击跳到覆盖它的文章；
 *   - 前端支持缩放 / 拖拽，加载后自动放大到本文星座。
 *
 * 知识点名称、难度 level（1~5）、重要度 weight（1~5）统一放在
 * source/_data/guide.yml 维护。新增文章只要补 guide，星图自动更新。
 */
hexo.extend.filter.register('after_render:html', function(html, locals) {
  const page = locals && locals.page;
  if (!page || !page.guide || page.layout !== 'post') return html;
  if (html.indexOf('data-q-guide') !== -1) return html;

  const { escapeHTML } = require('hexo-util');
  const guideData = (hexo.locals.get('data') || {}).guide || {};

  const esc = function(value) {
    return escapeHTML(value == null ? '' : String(value));
  };

  const clamp = function(value, min, max) {
    return Math.min(max, Math.max(min, value));
  };

  const norm = function(value) {
    return String(value || '')
      .replace(/<[^>]+>/g, '')
      .replace(/&nbsp;/g, ' ')
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&#x([0-9a-f]+);/gi, function(_, hex) {
        return String.fromCharCode(parseInt(hex, 16));
      })
      .replace(/&#(\d+);/g, function(_, dec) {
        return String.fromCharCode(parseInt(dec, 10));
      })
      .replace(/\s+/g, '')
      .trim();
  };

  const root = hexo.config.root || '/';
  const url = function(path) {
    if (!path) return '#';
    if (/^(https?:)?\/\//.test(path) || path.charAt(0) === '#') return path;
    return (root.endsWith('/') ? root : root + '/') + String(path).replace(/^\/+/, '');
  };

  // 找到文章所属分类对应的知识点表（例如 Pwn / Web / Misc / Reverse）
  const categories = page.categories ? page.categories.toArray() : [];
  const mapKey = Object.keys(guideData).find(function(key) {
    return categories.some(function(category) { return category.name === key; });
  });
  const map = (mapKey && guideData[mapKey]) || {};
  const allPoints = map.points || {};

  const seriesOrder = function(post) {
    const value = Number(post.series_order);
    return Number.isFinite(value) ? value : 9999;
  };

  // 同一系列的所有文章；没有系列时退化为当前文章
  let members = [page];
  if (page.series) {
    const matched = hexo.locals.get('posts')
      .toArray()
      .filter(function(post) { return post.series === page.series; })
      .sort(function(a, b) { return seriesOrder(a) - seriesOrder(b) || a.date - b.date; });
    if (matched.some(function(post) { return post.path === page.path; })) {
      members = matched;
    }
  }

  const entriesOf = function(post) {
    return (Array.isArray(post.guide) ? post.guide : [])
      .map(function(item) {
        return typeof item === 'string' ? { id: item } : (item || {});
      })
      .filter(function(item) { return item.id || item.name; });
  };

  const headingCache = {};

  const headingsOf = function(post) {
    const key = post.path || post.source || post.title;
    if (headingCache[key]) return headingCache[key];

    const list = [];
    const content = String(post.content || '');
    const headingRe = /<h([1-6])[^>]*id="([^"]+)"[^>]*>([\s\S]*?)<\/h\1>/g;
    let match;
    while ((match = headingRe.exec(content))) {
      list.push({ id: match[2], text: norm(match[3]) });
    }
    headingCache[key] = list;
    return list;
  };

  const findHeading = function(post, text) {
    const target = norm(text);
    if (!target) return '';
    const found = headingsOf(post).find(function(heading) {
      return heading.text === target;
    });
    return found ? found.id : '';
  };

  // 本文每个知识点对应的章节
  const currentAnchors = {};
  const mine = new Set();

  entriesOf(page).forEach(function(entry) {
    const id = entry.id || entry.name;
    if (!id) return;
    mine.add(id);
    currentAnchors[id] = entry.anchor
      ? String(entry.anchor).replace(/^#/, '')
      : findHeading(page, entry.heading || entry.name);
  });

  // 每个知识点由系列里最早的一篇文章负责，供跨文章跳转
  const coverage = new Map();

  members.forEach(function(post) {
    entriesOf(post).forEach(function(entry) {
      const id = entry.id || entry.name;
      if (!id || coverage.has(id)) return;

      const anchor = entry.anchor
        ? String(entry.anchor).replace(/^#/, '')
        : findHeading(post, entry.heading || entry.name);

      coverage.set(id, { post: post, entry: entry, anchor: anchor });
    });
  });

  const currentEntryById = {};
  entriesOf(page).forEach(function(entry) {
    const id = entry.id || entry.name;
    if (id) currentEntryById[id] = entry;
  });

  const ids = new Set([].concat(
    Array.from(coverage.keys()),
    Array.from(mine)
  ));

  const points = Array.from(ids).map(function(id) {
    const cover = coverage.get(id);
    const entry = (cover && cover.entry) || {};
    const currentEntry = currentEntryById[id] || {};
    const meta = allPoints[id] || {};
    const isMine = mine.has(id);
    const anchor = isMine
      ? (currentAnchors[id] || '')
      : (cover ? cover.anchor : '');
    const href = isMine
      ? (anchor ? '#' + anchor : '#')
      : (cover && cover.post ? url(cover.post.path) + (anchor ? '#' + anchor : '') : '#');

    const name = meta.name || entry.name || id;

    return {
      id: id,
      name: name,
      label: meta.short || name,
      level: clamp(Number(meta.level || entry.level || 3), 1, 5),
      weight: clamp(Number(meta.weight || entry.weight || 3), 1, 5),
      mine: isMine,
      anchor: anchor,
      heading: isMine
        ? (currentEntry.heading || currentEntry.name || '')
        : (entry.heading || entry.name || ''),
      href: href,
      order: cover ? seriesOrder(cover.post) : 9999
    };
  });

  if (points.length < 2) return html;

  points.sort(function(a, b) {
    return a.level - b.level || a.order - b.order || a.name.localeCompare(b.name, 'zh');
  });

  // 星域坐标：1000 x 600 的虚拟画布，难度越高越靠上
  const BANDS = {
    1: { center: 550, span: 46 },
    2: { center: 466, span: 76 },
    3: { center: 350, span: 96 },
    4: { center: 232, span: 96 },
    5: { center: 112, span: 76 }
  };

  const hashOf = function(value) {
    let hash = 0;
    const text = String(value || '');
    for (let i = 0; i < text.length; i += 1) {
      hash = ((hash << 5) - hash + text.charCodeAt(i)) | 0;
    }
    return Math.abs(hash);
  };

  [1, 2, 3, 4, 5].forEach(function(level) {
    const band = BANDS[level];
    const items = points.filter(function(point) { return point.level === level; });
    const count = items.length;

    items.forEach(function(point, index) {
      const slot = count === 1 ? 0.5 : (index + 0.5) / count;
      const wave = Math.sin((index + 0.5) * 2.25 + level * 1.1) * band.span * 0.5;
      const jitterX = (hashOf(point.id) % 100) / 100 - 0.5;
      const jitterY = (hashOf(point.id + '-y') % 100) / 100 - 0.5;

      point.x = clamp(90 + slot * 820 + jitterX * 26, 70, 930);
      point.y = clamp(band.center + wave + jitterY * 18, 48, 556);
    });
  });

  // 本文知识点聚成一圈放在中心，其他知识点推到外围。
  // 这样加载时“自动放大到高亮部分”才真的有意义。
  const minePoints = points.filter(function(point) { return point.mine; });

  if (minePoints.length) {
    const count = minePoints.length;
    const radius = count <= 1 ? 0 : Math.min(212, 84 + count * 14);

    minePoints.forEach(function(point, index) {
      const angle = -Math.PI / 2 + (index / count) * Math.PI * 2;
      const jitter = (hashOf(point.id + '-cluster') % 100) / 100 - 0.5;

      point.x = clamp(500 + Math.cos(angle) * (radius + jitter * 16), 70, 930);
      point.y = clamp(300 + Math.sin(angle) * (radius * 0.72 + jitter * 10), 48, 556);
    });

    const clear = radius + 120;

    points.forEach(function(point) {
      if (point.mine) return;

      const dx = point.x - 500;
      const dy = point.y - 300;
      const distance = Math.sqrt(dx * dx + dy * dy) || 1;

      if (distance < clear) {
        const push = clear + 30 + (hashOf(point.id) % 40);
        point.x = clamp(500 + (dx / distance) * push, 70, 930);
        point.y = clamp(300 + (dy / distance) * push * 0.9, 48, 556);
      }
    });
  }

  const bubbles = points.map(function(point) {
    const isLong = point.label.replace(/\s/g, '').length > 8;
    const className = 'q-guide__bubble' + (point.mine ? ' is-mine' : '') + (isLong ? ' is-long' : '');
    const target = point.mine && point.anchor
      ? ` data-target="${esc(point.anchor)}" data-heading="${esc(point.heading)}"`
      : '';

    return `
      <a class="${className}" data-level="${point.level}" data-weight="${point.weight}" data-x="${point.x.toFixed(1)}" data-y="${point.y.toFixed(1)}" draggable="false" href="${esc(point.href)}" aria-label="${esc(point.name)}" title="${esc(point.name)}" style="--x:${point.x.toFixed(1)}px;--y:${point.y.toFixed(1)}px;--w:${point.weight}"${target}>
        <span class="q-guide__label">${esc(point.label)}</span>
      </a>`;
  }).join('');

  const guide = `
<section class="q-guide" data-q-guide aria-label="做题指引">
  <div class="q-guide__stars" aria-hidden="true"></div>
  <div class="q-guide__head">
    <div class="q-guide__title">
      <span class="q-guide__icon" aria-hidden="true"><i class="fas fa-route"></i></span>
      <span class="q-guide__text">
        <span class="q-guide__eyebrow">${esc(page.series ? page.series + ' · 知识路径' : (map.label || '知识点星图'))}</span>
        <span class="q-guide__name">做题指引</span>
      </span>
    </div>
  </div>
  <div class="q-guide__viewport" data-q-viewport>
    <div class="q-guide__canvas" data-q-canvas>
      <svg class="q-guide__lines" data-q-lines viewBox="0 0 1000 600" aria-hidden="true"></svg>${bubbles}
    </div>
    <div class="q-guide__controls">
      <button type="button" data-q-zoom="in" aria-label="放大星图" title="放大"><i class="fas fa-plus"></i></button>
      <button type="button" data-q-zoom="out" aria-label="缩小星图" title="缩小"><i class="fas fa-minus"></i></button>
      <button type="button" data-q-zoom="fit" aria-label="回到本文知识点" title="回到本文知识点"><i class="fas fa-crosshairs"></i></button>
    </div>
  </div>
</section>`;

  return html.replace(/<article[^>]*id="article-container"[^>]*>/, article => article + guide);
}, 11);
