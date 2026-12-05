'use strict';

const stylesheet = 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/7.3.1/css/all.min.css';
const integrity = 'sha512-QeR2VH+lsBE5LSAe1Q5EnTBbe7XTBubt8dG93Y7gidSgdMCr8nVqKcfKAMyN96SV8KDbZVTDXChatu5G2KQGzg==';

hexo.extend.filter.register('after_render:html', function(html) {
  return html.replace(
    `<link rel="stylesheet" href="${stylesheet}">`,
    `<link rel="stylesheet" href="${stylesheet}" integrity="${integrity}" crossorigin="anonymous">`
  );
});
