const fs = require('fs');
const path = require('path');
const readline = require('readline');

const ENV_PATH = path.join(__dirname, '.env');
const GMAIL_CFG = path.join(__dirname, 'gmail_config.json');

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise(r => rl.question(q, r));

async function testSupabase(url, key) {
  const cleanUrl = url.replace(/\/+$/, '');
  const resp = await fetch(`${cleanUrl}/rest/v1/zyvora_users?select=email&limit=1`, {
    headers: key.startsWith('sb_secret_') ? { apikey: key } : { apikey: key, Authorization: `Bearer ${key}` }
  });
  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`HTTP ${resp.status}: ${txt.slice(0, 140)}`);
  }
  return true;
}

(async () => {
  console.log('\n==============================================================');
  console.log('   ZYVORA PLAY — SUPABASE + LIVEKIT OTOMATIK KURULUM');
  console.log('==============================================================');
  console.log('Bos biraktiginiz alanlar atlanir. Gmail ayarlariniz otomatik korunur.\n');

  const sbUrl = (await ask('1) SUPABASE_URL (orn: https://xxxx.supabase.co): ')).trim().replace(/\/+$/, '');
  const sbKey = (await ask('2) SUPABASE Secret / service_role Key: ')).trim();
  const lkUrl = (await ask('3) LIVEKIT_URL (orn: wss://xxxx.livekit.cloud): ')).trim();
  const lkKey = (await ask('4) LIVEKIT_API_KEY: ')).trim();
  const lkSec = (await ask('5) LIVEKIT_API_SECRET: ')).trim();

  if (sbUrl && sbKey) {
    console.log('\nSupabase baglantisi ve zyvora_users tablosu test ediliyor...');
    try {
      await testSupabase(sbUrl, sbKey);
      console.log('[BASARILI] Supabase baglantisi ve tablolar hazir!');
    } catch (e) {
      console.log('[UYARI] Supabase testi basarisiz:', e.message);
      console.log('Not: Supabase SQL Editor icinde tablolari olusturdugunuzdan emin olun.');
    }
  }

  let gmailUser = '';
  let gmailPass = '';
  try {
    if (fs.existsSync(GMAIL_CFG)) {
      const g = JSON.parse(fs.readFileSync(GMAIL_CFG, 'utf8'));
      gmailUser = String(g.gmailUser || '').trim();
      gmailPass = String(g.gmailAppPassword || '').replace(/\s+/g, '');
    }
  } catch {}

  const lines = [
    'PORT=3000',
    `SUPABASE_URL=${sbUrl}`,
    `SUPABASE_SERVICE_ROLE_KEY=${sbKey}`,
    `LIVEKIT_URL=${lkUrl}`,
    `LIVEKIT_API_KEY=${lkKey}`,
    `LIVEKIT_API_SECRET=${lkSec}`,
    `GMAIL_USER=${gmailUser}`,
    `GMAIL_APP_PASSWORD=${gmailPass}`
  ];
  fs.writeFileSync(ENV_PATH, lines.join('\n') + '\n', 'utf8');
  console.log('\n[TAMAM] .env dosyasi otomatik olusturuldu!');
  console.log('Simdi BASLAT.bat ile sunucuyu acip http://localhost:3000/api/ping adresinden kontrol edebilirsin.\n');
  rl.close();
})();
