'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const root = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'web', 'static', 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(root, 'web', 'static', 'js', 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(root, 'web', 'static', 'css', 'style.css'), 'utf8').replace(/\r\n/g, '\n');

// #app-shell is display:none until it receives .active, and body.auth-checking
// hides it as well. A toast inside either container cannot be seen on the login page.
function toastContainerAncestors(html) {
  const source = html.replace(/<!--[\s\S]*?-->/g, '');
  const stack = [];
  let ancestors = null;
  for (const match of source.matchAll(/<div\b[^>]*>|<\/div>/gi)) {
    const tag = match[0];
    if (/^<\/div/i.test(tag)) {
      stack.pop();
      continue;
    }
    const id = (tag.match(/\bid="([^"]*)"/i) || [])[1] || '';
    if (id === 'toast-container') {
      if (ancestors) throw new Error('#toast-container appears more than once');
      ancestors = stack.slice();
    }
    stack.push(id);
  }
  return ancestors;
}

function assertToastOutsideHiddenShell(source) {
  const ancestors = toastContainerAncestors(source);
  assert.ok(ancestors, '#toast-container is missing');
  for (const id of ['app-shell', 'page-login']) {
    assert.equal(
      ancestors.includes(id),
      false,
      `#toast-container is inside #${id}, which is display:none in one panel state; keep the toast outside #app-shell and #page-login`,
    );
  }
}

test('login notifications remain outside the hidden application shell', () => {
  // Before 1460461 the toast sat inside #app-shell, after an inner </div>.
  const historical = `
<div id="app-shell">
  <div class="modal-footer" id="modal-footer"></div>
  <!-- Toast -->
  <div id="toast-container"></div>
</div>`;
  assert.throws(() => assertToastOutsideHiddenShell(historical), /inside #app-shell/);

  // The previous test matched this comment, so the same markup still passed
  // when the toast was moved back inside the shell.
  const commentBesideHiddenToast = `
<div id="app-shell">
  <div id="modal-footer"></div>
  <!-- Login errors must remain visible while the application shell is hidden. -->
  <div id="toast-container" aria-live="polite"></div>
</div>`;
  assert.match(
    commentBesideHiddenToast,
    /<\/div>\s*<!-- Login errors must remain visible while the application shell is hidden\. -->\s*<div id="toast-container" aria-live="polite"><\/div>/,
  );
  assert.throws(() => assertToastOutsideHiddenShell(commentBesideHiddenToast), /inside #app-shell/);

  assertToastOutsideHiddenShell(html);
  assert.equal((html.match(/id="toast-container"/g) || []).length, 1);
});

test('login failures show Chinese credential and rate-limit messages', () => {
  assert.match(app, /return '用户名或密码错误'/);
  assert.match(app, /登录尝试次数过多，请在 \$\{Math\.ceil\(seconds\)\} 秒后重试/);
  assert.match(app, /loginButtonEl\.textContent = `\$\{remaining\} 秒后重试`/);
  assert.match(app, /Toast\.error\(loginErrorMessage\(err\)\)/);
});

test('error notifications keep red text after the shared toast theme override', () => {
  const sharedToastRule = css.lastIndexOf('.toast,\nhtml[data-theme="light"] .toast');
  const errorToastRule = css.lastIndexOf('.toast.error,\nhtml[data-theme="light"] .toast.error');
  assert.ok(sharedToastRule >= 0);
  assert.ok(errorToastRule > sharedToastRule);
  assert.match(css.slice(errorToastRule, errorToastRule + 180), /color:\s*var\(--red\)/);
});
