const socket = io();
const messages = document.getElementById('messages');
const form = document.getElementById('messageForm');
const input = document.getElementById('messageInput');
socket.on('connect', () => socket.emit('join'));
function addMessage(message) {
  const article = document.createElement('article');
  article.className = 'message' + (message.username === window.FISHCHAT_USERNAME ? ' mine' : '');
  const bubble = document.createElement('div'); bubble.className = 'bubble';
  const sender = document.createElement('div'); sender.className = 'sender'; sender.textContent = message.username;
  const body = document.createElement('div'); body.className = 'body-text'; body.textContent = message.body;
  const time = document.createElement('time'); time.textContent = (message.created_at || '').slice(11,16);
  bubble.append(sender, body, time); article.append(bubble); messages.append(article);
  messages.scrollTop = messages.scrollHeight;
}
socket.on('new_message', addMessage);
form.addEventListener('submit', event => {
  event.preventDefault();
  const body = input.value.trim();
  if (!body) return;
  socket.emit('send_message', {body});
  input.value = ''; input.focus();
});
messages.scrollTop = messages.scrollHeight;
if ('serviceWorker' in navigator) window.addEventListener('load', () => navigator.serviceWorker.register('/static/sw.js').catch(()=>{}));
