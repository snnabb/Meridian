'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const PANEL = path.join(__dirname, '..', 'web', 'static');

const LIGHT_THEME_RULES = [
  [/data-theme/, 'data-theme'],
  [/theme-toggle|theme-icon/, 'theme toggle'],
  [/meridian-theme|MeridianTheme/, 'stored theme or theme switcher'],
  [/color-scheme:\s*light/, 'light color-scheme'],
  [/saved theme preference|light-mode preference|light theme/i, 'light-theme comment'],
  [/切换到白色背景|切换到黑色背景/, 'theme toggle label'],
  [/\btheme\.js\b/, 'theme.js'],
  [/=\s*['"]light['"]|===?\s*['"]light['"]/, 'light theme value'],
];

function lightThemeViolations(files) {
  const violations = [];
  for (const file of files) {
    const lines = file.text.split(/\n/);
    lines.forEach((line, index) => {
      for (const [pattern, reason] of LIGHT_THEME_RULES) {
        if (pattern.test(line)) {
          violations.push(`${file.name}:${index + 1}: ${reason}: ${line.trim()}`);
        }
      }
    });
  }
  return violations;
}

function panelSources() {
  const files = [];
  const visit = directory => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        visit(full);
        continue;
      }
      if (!/\.(js|css|html)$/.test(entry.name)) continue;
      files.push({
        name: path.relative(path.join(__dirname, '..'), full).split(path.sep).join('/'),
        text: fs.readFileSync(full, 'utf8'),
      });
    }
  };
  visit(PANEL);
  return files;
}

test('the light-theme code that was left in the panel is rejected', () => {
  const historical = [
    {
      name: 'web/static/css/style.css',
      text: '/* Kept for older saved theme preferences and embedded clients. */\nhtml[data-theme="light"] {\n  color-scheme: light;',
    },
    {
      name: 'web/static/index.html',
      text: '<script src="/js/theme.js?v=1.14.2"></script>\n<button class="theme-toggle theme-toggle-header" id="theme-toggle" aria-label="切换到白色背景">',
    },
    {
      name: 'web/static/js/theme.js',
      text: "const STORAGE_KEY = 'meridian-theme';\nconst LIGHT = 'light';\nroot.MeridianTheme = {};",
    },
    {
      name: 'web/static/js/app.js',
      text: "window.localStorage.removeItem('meridian-theme');\ndocument.documentElement.setAttribute('data-theme', 'dark');",
    },
    {
      name: 'web/static/js/pages/traffic.js',
      text: "getAttribute('data-theme') === 'light';\nwindow.addEventListener('meridian-theme-change', () => {});",
    },
  ];
  const violations = lightThemeViolations(historical);
  for (const file of historical) {
    assert.ok(
      violations.some(item => item.startsWith(`${file.name}:`)),
      `light theme in ${file.name} was accepted:\n${violations.join('\n')}`,
    );
  }
});

test('the panel stays dark and has no theme switcher', () => {
  const violations = lightThemeViolations(panelSources());
  if (fs.existsSync(path.join(PANEL, 'js', 'theme.js'))) {
    violations.unshift('web/static/js/theme.js: theme.js is the light-theme switcher');
  }
  assert.deepEqual(
    violations,
    [],
    `light theme cannot grow back. Remove light-theme CSS, the theme toggle, and theme switching.\n${violations.join('\n')}`,
  );
});
