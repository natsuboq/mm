// ============================================================================
// Отправка почты (письма для восстановления пароля).
// Нужен SMTP-сервер: переменные окружения SMTP_HOST, SMTP_PORT (по умолчанию 587),
// SMTP_USER, SMTP_PASS, MAIL_FROM (например: "Целуй и знакомься <no-reply@ваш-домен.az>").
// Подойдёт любой SMTP: Gmail (пароль приложения), Brevo, Mailgun, SendGrid, почта вашего хостинга.
// Если SMTP не задан и сайт запущен не в production, ссылка просто печатается в консоль сервера (для проверки).
// ============================================================================
let transporter = null;
const configured = () => !!(process.env.SMTP_HOST && process.env.MAIL_FROM);

function getTransporter() {
  if (!transporter) {
    const nodemailer = require('nodemailer');
    const port = Number(process.env.SMTP_PORT) || 587;
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST, port, secure: port === 465,
      auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS || '' } : undefined
    });
  }
  return transporter;
}

async function send(to, subject, text, html) {
  await getTransporter().sendMail({ from: process.env.MAIL_FROM, to, subject, text, html });
}

module.exports = { configured, send };
