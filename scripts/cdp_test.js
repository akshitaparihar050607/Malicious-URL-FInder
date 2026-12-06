const http = require('http');
const fs = require('fs');

async function getJson(path) {
  return new Promise((resolve, reject) => {
    http.get({ hostname: 'localhost', port: 9222, path }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => resolve(JSON.parse(data)));
    }).on('error', reject);
  });
}

function cdpSend(ws, method, params = {}) {
  return new Promise((resolve) => {
    const id = Math.floor(Math.random() * 1000000);
    const handler = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id === id) {
        ws.removeEventListener('message', handler);
        resolve(msg.result);
      }
    };
    ws.addEventListener('message', handler);
    ws.send(JSON.stringify({ id, method, params }));
  });
}

async function loginApi(username, password) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ username, password });
    const req = http.request({
      hostname: 'localhost',
      port: 8001,
      path: '/auth/login',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload)
      }
    }, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve(JSON.parse(data)));
    });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

const { spawn } = require('child_process');

async function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

async function run() {
  console.log('Spawning Chrome headless with remote debugging on port 9222...');
  const chromeProc = spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', [
    '--headless',
    '--disable-gpu',
    '--remote-debugging-port=9222',
    '--user-data-dir=/tmp/chrome-test-' + Date.now(),
  ]);

  let connected = false;
  for (let i = 0; i < 20; i++) {
    try {
      await getJson('/json/version');
      connected = true;
      break;
    } catch (e) {
      await sleep(300);
    }
  }

  if (!connected) {
    chromeProc.kill();
    throw new Error('Could not connect to Chrome on port 9222');
  }

  const targets = await getJson('/json/list');
  const target = targets[0] || (await getJson('/json/new'));
  const wsUrl = target.webSocketDebuggerUrl;
  console.log('Connecting to target:', wsUrl);

  const ws = new WebSocket(wsUrl);
  await new Promise(r => ws.addEventListener('open', r));

  await cdpSend(ws, 'Page.enable');
  await cdpSend(ws, 'Runtime.enable');

  async function capture(filename, width, height) {
    await cdpSend(ws, 'Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: width < 768
    });
    await sleep(800);
    const { data } = await cdpSend(ws, 'Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(filename, Buffer.from(data, 'base64'));
    console.log('Saved screenshot:', filename);
  }

  // 1. Home at 1440px
  console.log('1. Testing Home at 1440px...');
  await cdpSend(ws, 'Page.navigate', { url: 'http://localhost:8001/site/' });
  await sleep(1500);
  await capture('test_home_1440.png', 1440, 900);

  // 2. Feed at 1440px
  console.log('2. Testing Feed at 1440px...');
  await cdpSend(ws, 'Page.navigate', { url: 'http://localhost:8001/site/#/feed' });
  await sleep(1500);
  await capture('test_feed_1440.png', 1440, 900);

  // 3. Responsive tests
  console.log('3. Testing Tablet (768px) and Mobile (360px)...');
  await cdpSend(ws, 'Page.navigate', { url: 'http://localhost:8001/site/' });
  await sleep(1500);
  await capture('test_home_768.png', 768, 1024);
  await capture('test_home_360.png', 360, 800);

  await cdpSend(ws, 'Page.navigate', { url: 'http://localhost:8001/site/#/feed' });
  await sleep(1500);
  await capture('test_feed_768.png', 768, 1024);
  await capture('test_feed_360.png', 360, 800);

  // 4. Test Roles in UI
  const roles = [
    { username: 'viewer1', role: 'viewer' },
    { username: 'analyst1', role: 'analyst' },
    { username: 'investigator1', role: 'investigator' },
    { username: 'admin1', role: 'admin' },
  ];

  for (const u of roles) {
    console.log(`4. Testing Role: ${u.username} (${u.role})...`);
    const authData = await loginApi(u.username, 'CyberPass@2026');
    const sessionObj = {
      token: authData.access_token,
      userId: authData.user_id,
      username: authData.username,
      role: authData.role.toLowerCase(),
      exp: Date.now() + 3600000
    };

    // Navigate to /site/ and set sessionStorage
    await cdpSend(ws, 'Page.navigate', { url: 'http://localhost:8001/site/' });
    await sleep(800);
    await cdpSend(ws, 'Runtime.evaluate', {
      expression: `sessionStorage.setItem('cp_session', JSON.stringify(${JSON.stringify(sessionObj)}))`
    });

    // Navigate to Docket / Sign in page
    await cdpSend(ws, 'Page.navigate', { url: 'http://localhost:8001/site/#/login' });
    await sleep(1800);
    await capture(`test_role_${u.role}.png`, 1440, 1100);
  }

  console.log('All automated browser tests completed successfully!');
  ws.close();
  chromeProc.kill();
  process.exit(0);
}

run().catch(err => {
  console.error('Test error:', err);
  process.exit(1);
});
