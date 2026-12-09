const fs = require('fs');
const path = require('path');
const tls = require('tls');
const readline = require('readline');

const CFG_PATH = path.join(__dirname, 'gmail_config.json');

function sendTestEmail(fromUser, appPass) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: 'smtp.gmail.com', port: 465, servername: 'smtp.gmail.com', timeout: 12000 });
    let buf = '';
    let step = 0;
    let done = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      try { sock.end(); } catch {}
      if (err) reject(err); else resolve(true);
    };
    sock.setEncoding('utf8');
    sock.on('timeout', () => finish(new Error('Baglanti zaman asimina ugradi (SMTP_TIMEOUT)')));
    sock.on('error', (err) => finish(err));

    const subject = 'Zyvora Play Gmail Dogrulama Sistemi Aktif!';
    const html = '<div style="font-family:Arial,sans-serif;padding:20px;background:#0d0822;color:#fff;border-radius:12px;"><h2 style="color:#fbbf24;">Zyvora Play Gmail Baglantisi Basarili!</h2><p>Artik tum 6 haneli kayit dogrulama kodlari dogrudan oyuncularin Gmail gelen kutusuna gidecektir.</p></div>';
    const rawMsg =
      `From: "Zyvora Play" <${fromUser}>\r\n` +
      `To: <${fromUser}>\r\n` +
      `Subject: =?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=\r\n` +
      `MIME-Version: 1.0\r\n` +
      `Content-Type: text/html; charset=UTF-8\r\n` +
      `Content-Transfer-Encoding: base64\r\n\r\n` +
      Buffer.from(html, 'utf8').toString('base64') + '\r\n.\r\n';

    const cmds = [
      () => 'EHLO zyvoraplay.local\r\n',
      () => 'AUTH LOGIN\r\n',
      () => Buffer.from(fromUser, 'utf8').toString('base64') + '\r\n',
      () => Buffer.from(appPass, 'utf8').toString('base64') + '\r\n',
      () => `MAIL FROM:<${fromUser}>\r\n`,
      () => `RCPT TO:<${fromUser}>\r\n`,
      () => 'DATA\r\n',
      () => rawMsg,
      () => 'QUIT\r\n'
    ];

    sock.on('data', (chunk) => {
      buf += chunk;
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || '';
      for (const line of lines) {
        if (!line || /^\d{3}-/.test(line)) continue;
        const code = parseInt(line.slice(0, 3), 10);
        if (Number.isNaN(code) || code >= 400) return finish(new Error(`SMTP ${code}: ${line}`));
        if (step < cmds.length) sock.write(cmds[step++]());
        else return finish(null);
      }
    });
  });
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise(r => rl.question(q, r));

(async () => {
  console.log('\n==============================================================');
  console.log('   ZYVORA PLAY — GERCEK GMAIL DOGRULAMA KODU KURULUMU (1 KEZ)');
  console.log('==============================================================');
  console.log('1) Tarayicida https://myaccount.google.com/apppasswords adresini ac.');
  console.log('   (2 Adimli Dogrulama acik olmali)');
  console.log('2) Uygulama adina "Zyvora Play" yaz ve 16 haneli sifreyi kopyala.');
  console.log('3) Asagiya Gmail adresini ve 16 haneli Uygulama Sifresini yapistir.\n');

  const gmailUser = (await ask('Gonderici Gmail Adresin (orn: adiniz@gmail.com): ')).trim().toLowerCase();
  const rawPass = (await ask('16 Haneli Google Uygulama Sifresi: ')).replace(/\s+/g, '');

  if (!gmailUser.endsWith('@gmail.com') || rawPass.length < 12) {
    console.log('\n[HATA] Gecerli bir @gmail.com adresi ve 16 haneli Uygulama Sifresi girmelisiniz!');
    rl.close();
    process.exit(1);
  }

  console.log('\nGmail SMTP baglantisi test ediliyor ve test e-postasi gonderiliyor...');
  try {
    await sendTestEmail(gmailUser, rawPass);
    fs.writeFileSync(CFG_PATH, JSON.stringify({ gmailUser, gmailAppPassword: rawPass }, null, 2), 'utf8');
    console.log('\n[BASARILI!] Test e-postasi Gmail gelen kutuna gonderildi ve ayarlar kaydedildi!');
    console.log('Artik BASLAT.bat ile sunucuyu actiginda tum 6 haneli dogrulama kodlari dogrudan Gmail kutusuna gidecektir.\n');
  } catch (err) {
    console.log('\n[HATA] Gmail baglantisi basarisiz:', err.message);
    console.log('Not: Normal Gmail sifrenizi degil, Google "Uygulama Sifreleri" bolumunden aldiginiz 16 haneli sifreyi girin.\n');
  }
  rl.close();
})();
