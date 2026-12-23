// Draws the pairing icons (snakey/pair/icons) as 24 x 24 dots for the
// terminal: snakey/pair/pairterm/icons.dots, 72 bytes an icon, row by row, the most
// significant bit first. Run it again when an icon changes:
//   node scripts/icon-dots.js     (needs Playwright with Chromium)
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const dir = path.join(root, 'snakey/pair/icons');
const size = 24;

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.svg')).sort();
  const out = Buffer.alloc((files.length * size * size) / 8);
  for (const [n, file] of files.entries()) {
    const svg = fs.readFileSync(path.join(dir, file)).toString('base64');
    const dots = await page.evaluate(async ([svg, size]) => {
      const image = new Image(size, size);
      image.src = 'data:image/svg+xml;base64,' + svg;
      await image.decode();
      const canvas = new OffscreenCanvas(size, size).getContext('2d');
      // The drawings reach 1 of 32 units from each edge.
      canvas.drawImage(image, -size / 30, -size / 30, (size * 32) / 30, (size * 32) / 30);
      const { data } = canvas.getImageData(0, 0, size, size);
      return Array.from({ length: size * size }, (_, i) => data[i * 4 + 3] > 127);
    }, [svg, size]);
    dots.forEach((on, i) => { if (on) out[(n * size * size + i) >> 3] |= 0x80 >> (i & 7); });
  }
  fs.writeFileSync(path.join(root, 'snakey/pair/pairterm/icons.dots'), out);
  await browser.close();
})();
