// server.js — мини-релей между Cloudflare Worker (MathMaster) и GigaChat (Сбер)
//
// Зачем этот сервер вообще нужен:
// Cloudflare Workers на бесплатном тарифе не умеют доверять TLS-сертификату,
// который отдаёт сервер GigaChat (он подписан НУЦ Минцифры РФ, а не обычным
// публичным CA). Обычный Node.js-процесс (не "эджевый" воркер, а полноценный
// контейнер) может явно подгрузить этот корневой сертификат в HTTP-клиент —
// именно это здесь и происходит.
//
// Схема:
//   Cloudflare Worker  --(обычный HTTPS, обычный сертификат)-->  ЭТОТ сервер
//   ЭТОТ сервер        --(HTTPS с доверием к НУЦ Минцифры)-->    GigaChat API
//
// ВАЖНО про сертификат: байты сертификата НЕЛЬЗЯ воспроизводить по памяти —
// они должны быть абсолютно точными. Поэтому сервер при старте СКАЧИВАЕТ
// актуальные сертификаты с официальной страницы Минцифры (gu-st.ru) и
// использует их для проверки соединения с GigaChat. Если скачивание не
// удалось — сервер не падает, но запросы к GigaChat будут возвращать понятную
// ошибку (см. ensureGigaChatAgent).

const express = require('express');
const axios = require('axios');
const https = require('https');
const tls = require('tls');
const FormData = require('form-data');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '15mb' })); // фото доски в base64 может быть увесистым

const PORT = process.env.PORT || 3000;

// Секрет, которым Cloudflare Worker подтверждает, что запрос от него, а не от
// случайного человека, нашедшего адрес релея. Задаётся отдельно от GigaChat-ключа.
const RELAY_SECRET = process.env.RELAY_SECRET || '';

// Ключ GigaChat (Authorization key / Client Secret из Sber Developers) — теперь
// живёт здесь, а не в Cloudflare Worker.
const GIGACHAT_AUTH_KEY = process.env.GIGACHAT_AUTH_KEY || '';
const GIGACHAT_SCOPE = process.env.GIGACHAT_SCOPE || 'GIGACHAT_API_PERS';
const GIGACHAT_OAUTH_URL = 'https://ngw.devices.sberbank.ru:9443/api/v2/oauth';
const GIGACHAT_BASE_URL = (process.env.GIGACHAT_BASE_URL || 'https://gigachat.devices.sberbank.ru/api/v1').replace(/\/+$/, '');
const GIGACHAT_MODEL_VISION = process.env.GIGACHAT_MODEL_VISION || 'GigaChat-2-Max';
const GIGACHAT_MODEL_CHAT = process.env.GIGACHAT_MODEL_CHAT || 'GigaChat-2';

// Официальные PEM-файлы корневого и промежуточного сертификата НУЦ Минцифры.
// Это официальная страница Минцифры/Госуслуг, откуда сертификаты рекомендуют
// скачивать (обычный публичный CA, так что скачать её через https — не проблема).
const CERT_URLS = [
  'https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.pem',
  'https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.pem'
];

let gigachatAgent = null;
let gigachatAgentError = null;

async function downloadCert(url) {
  const res = await axios.get(url, { responseType: 'text', timeout: 15000 });
  const pem = String(res.data).trim();
  if (!pem.includes('BEGIN CERTIFICATE')) {
    throw new Error(`Файл по адресу ${url} не похож на PEM-сертификат`);
  }
  return pem;
}

async function buildGigachatAgent() {
  const certs = [];
  for (const url of CERT_URLS) {
    certs.push(await downloadCert(url));
  }
  // tls.rootCertificates — встроенный список обычных публичных CA (Node 12+).
  // Добавляем к нему сертификаты Минцифры, чтобы НЕ сломать доверие ко всем
  // остальным доменам, которые этот процесс может дёргать.
  const ca = [...tls.rootCertificates, ...certs];
  return new https.Agent({ ca });
}

// Пытаемся собрать agent один раз при старте. Если сеть/страница недоступны —
// пробуем ещё раз лениво при первом реальном запросе, чтобы временный сбой при
// старте (например, "спит" бесплатный хостинг) не залипал навсегда.
async function ensureGigaChatAgent() {
  if (gigachatAgent) return gigachatAgent;
  try {
    gigachatAgent = await buildGigachatAgent();
    gigachatAgentError = null;
    console.log('[gigachat] сертификаты НУЦ Минцифры загружены, TLS-доверие настроено');
  } catch (err) {
    gigachatAgentError = err;
    console.error('[gigachat] не удалось загрузить сертификаты Минцифры:', err.message);
  }
  return gigachatAgent;
}
ensureGigaChatAgent();

function fail(res, status, message) {
  res.status(status).json({ error: message });
}

/* ============ ПРОМПТЫ (те же, что и в worker.js, чтобы ответы были в одном стиле) ============ */

function buildExplainSystemPrompt(problem) {
  return [
    'Ты — доброжелательный учитель математики для школьника 6-8 класса.',
    'На картинке — фото рукописного текста на доске (светлые линии на тёмном фоне): там задача, и, возможно, попытка её решить.',
    problem ? `Условие задачи: "${problem}".` : 'Условие не указано — определи, какая задача написана на доске.',
    'Ответь МАКСИМАЛЬНО КРАТКО, без лишних слов и вступлений. Сделай так:',
    '1) Одной короткой строкой напиши, что ты прочитал/понял на доске.',
    '2) Реши задачу по шагам, но каждый шаг — это одна короткая строка (без длинных объяснений "почему").',
    '3) Если на доске была попытка решения и в ней ошибка — одной строкой укажи, на каком шаге ошибка и как исправить. Если попытки решения нет или она верна — пропусти этот пункт.',
    '4) Отдельной строкой: "Итоговый ответ: ..." с окончательным результатом.',
    'ЗАПРЕЩЕНО использовать LaTeX и markdown: никаких \\[ \\], \\( \\), символов $, \\times, \\cdot, \\frac, заголовков ### , звёздочек ** для выделения.',
    'Степени пиши так: x^2 или x² (символом ² ³), умножение — знаком × или *, деление — ÷ или /.',
    'Пиши по-русски, коротко и по делу, обычным текстом без разметки.'
  ].join(' ');
}

function buildChatSystemPrompt(problem, solution) {
  return [
    'Ты — доброжелательный учитель математики для школьника 6-8 класса.',
    'Ученик уже получил разбор задачи и теперь задаёт уточняющий вопрос по нему — отвечай именно на вопрос, не повторяй весь разбор заново.',
    problem ? `Условие задачи: "${problem}".` : 'Условие задачи ученик не указал.',
    solution ? `Твой предыдущий разбор решения: "${solution}".` : 'Предыдущего разбора нет — если вопрос ссылается на него, уточни, что не видишь его.',
    'Отвечай коротко: 1-4 коротких строки, без вступлений вроде "привет" или "давай посмотрим".',
    'ЗАПРЕЩЕНО использовать LaTeX и markdown: никаких \\[ \\], \\( \\), символов $, \\times, \\cdot, \\frac, заголовков ### , звёздочек ** для выделения.',
    'Степени пиши так: x^2 или x² (символом ² ³), умножение — знаком × или *, деление — ÷ или /.',
    'Пиши по-русски, простым текстом без разметки.'
  ].join(' ');
}

/* ============ ВЫЗОВЫ GIGACHAT (через доверенный agent) ============ */

async function gigachatGetToken(agent) {
  if (!GIGACHAT_AUTH_KEY) {
    const err = new Error('На релее не настроен GIGACHAT_AUTH_KEY.');
    err.status = 500;
    throw err;
  }
  try {
    const res = await axios.post(
      GIGACHAT_OAUTH_URL,
      'scope=' + GIGACHAT_SCOPE,
      {
        httpsAgent: agent,
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Accept': 'application/json',
          'RqUID': crypto.randomUUID(),
          'Authorization': `Basic ${GIGACHAT_AUTH_KEY}`
        },
        timeout: 20000
      }
    );
    if (!res.data || !res.data.access_token) {
      const err = new Error('GigaChat вернул ответ без access_token — проверь GIGACHAT_AUTH_KEY.');
      err.status = 500;
      throw err;
    }
    return res.data.access_token;
  } catch (err) {
    if (err.response) {
      const e = new Error(`GigaChat не выдал токен (${err.response.status}): ${JSON.stringify(err.response.data).slice(0, 300)}`);
      e.status = err.response.status === 429 ? 429 : 502;
      throw e;
    }
    throw err;
  }
}

async function gigachatUploadImage(agent, token, base64Image) {
  const buffer = Buffer.from(base64Image, 'base64');
  const form = new FormData();
  form.append('file', buffer, { filename: 'board.png', contentType: 'image/png' });
  form.append('purpose', 'general');

  try {
    const res = await axios.post(`${GIGACHAT_BASE_URL}/files`, form, {
      httpsAgent: agent,
      headers: { ...form.getHeaders(), 'Authorization': `Bearer ${token}` },
      timeout: 30000
    });
    if (!res.data || !res.data.id) {
      const err = new Error('GigaChat не вернул id загруженного файла.');
      err.status = 502;
      throw err;
    }
    return res.data.id;
  } catch (err) {
    if (err.response) {
      const e = new Error(`GigaChat не принял фото доски (${err.response.status}): ${JSON.stringify(err.response.data).slice(0, 300)}`);
      e.status = err.response.status === 429 ? 429 : 502;
      throw e;
    }
    throw err;
  }
}

async function gigachatCompletions(agent, token, model, messages, maxTokens) {
  try {
    const res = await axios.post(
      `${GIGACHAT_BASE_URL}/chat/completions`,
      { model, temperature: 0.3, max_tokens: maxTokens, messages },
      {
        httpsAgent: agent,
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'Authorization': `Bearer ${token}` },
        timeout: 60000
      }
    );
    return (res.data.choices && res.data.choices[0] && res.data.choices[0].message && res.data.choices[0].message.content) || '';
  } catch (err) {
    if (err.response) {
      const e = new Error(`ИИ (GigaChat) ответил с ошибкой ${err.response.status}: ${JSON.stringify(err.response.data).slice(0, 300)}`);
      e.status = err.response.status === 429 ? 429 : 502;
      throw e;
    }
    throw err;
  }
}

/* ============ РОУТ ============ */

app.get('/', (req, res) => {
  // health-check / способ "разбудить" бесплатный хостинг перед реальным запросом
  res.json({ ok: true, gigachatReady: !!gigachatAgent, certError: gigachatAgentError ? gigachatAgentError.message : null });
});

app.post('/api/gigachat', async (req, res) => {
  if (RELAY_SECRET) {
    const provided = req.get('X-Relay-Secret') || '';
    if (provided !== RELAY_SECRET) {
      return fail(res, 401, 'Неверный или отсутствующий X-Relay-Secret.');
    }
  }

  const agent = await ensureGigaChatAgent();
  if (!agent) {
    return fail(res, 502, `Релей не смог загрузить сертификаты НУЦ Минцифры: ${gigachatAgentError ? gigachatAgentError.message : 'неизвестная ошибка'}. Попробуй ещё раз чуть позже.`);
  }

  const { mode, problem, solution, question, history, image } = req.body || {};

  try {
    const token = await gigachatGetToken(agent);
    let text;

    if (mode === 'chat') {
      const q = (question || '').trim();
      if (!q) return fail(res, 400, 'Пустой вопрос.');
      const trimmedHistory = Array.isArray(history) ? history.slice(-12).filter(m => m && typeof m.text === 'string' && m.text.trim()) : [];
      const messages = [
        { role: 'system', content: buildChatSystemPrompt(problem || '', solution || '') },
        ...trimmedHistory.map(m => ({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.text).slice(0, 2000) })),
        { role: 'user', content: q.slice(0, 2000) }
      ];
      text = await gigachatCompletions(agent, token, GIGACHAT_MODEL_CHAT, messages, 500);
    } else {
      if (!image) return fail(res, 400, 'Пустое изображение доски.');
      const fileId = await gigachatUploadImage(agent, token, image);
      const messages = [
        { role: 'user', content: buildExplainSystemPrompt(problem || ''), attachments: [fileId] }
      ];
      text = await gigachatCompletions(agent, token, GIGACHAT_MODEL_VISION, messages, 1400);
    }

    res.json({ text, provider: 'gigachat' });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Неизвестная ошибка релея.' });
  }
});

app.listen(PORT, () => {
  console.log(`GigaChat-релей запущен на порту ${PORT}`);
});
