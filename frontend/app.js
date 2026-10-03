async function api(path, opts = {}) {
  const t = localStorage.getItem('token');
  opts.headers = { ...(opts.headers || {}), ...(t ? { Authorization: 'Bearer ' + t } : {}) };
  const r = await fetch('/api' + path, opts);
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || 'Something went wrong');
  return d;
}

function logout() {
  localStorage.clear();
  location.href = 'index.html';
}