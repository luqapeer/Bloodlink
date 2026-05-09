let authToken = '';
let currentUser = null;
let latestRequestId = '';

const t = {
  en: {
    headline: 'Connecting Hearts, Saving Lives',
    subheadline: 'Register as a donor or request blood in minutes across Pakistan.',
    auth: 'Sign In / Sign Up',
    signup: 'Sign Up',
    signin: 'Sign In'
  },
  ur: {
    headline: 'دلوں کو ملائیں، زندگیاں بچائیں',
    subheadline: 'پاکستان بھر میں چند منٹ میں ڈونر رجسٹر کریں یا خون کی درخواست دیں۔',
    auth: 'سائن اِن / سائن اَپ',
    signup: 'سائن اَپ',
    signin: 'سائن اِن'
  }
};

function setLang(lang) {
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t[lang][el.dataset.i18n] || el.textContent;
  });
  document.getElementById('langEn').classList.toggle('active', lang === 'en');
  document.getElementById('langUr').classList.toggle('active', lang === 'ur');
}

document.getElementById('langEn').addEventListener('click', () => setLang('en'));
document.getElementById('langUr').addEventListener('click', () => setLang('ur'));

async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

async function loadCaptcha(formId, labelId) {
  const data = await api('/api/captcha');
  const form = document.getElementById(formId);
  form.captchaId.value = data.captchaId;
  document.getElementById(labelId).textContent = `CAPTCHA: ${data.question}`;
}

document.getElementById('signupForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = Object.fromEntries(fd.entries());
  try {
    await api('/api/auth/signup', { method: 'POST', body: JSON.stringify(payload) });
    document.getElementById('authStatus').textContent = 'Signup successful. Please sign in.';
    e.target.reset();
  } catch (err) {
    document.getElementById('authStatus').textContent = err.message;
  } finally {
    loadCaptcha('signupForm', 'signupCaptchaQ');
  }
});

document.getElementById('signinForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = Object.fromEntries(fd.entries());
  try {
    const data = await api('/api/auth/signin', { method: 'POST', body: JSON.stringify(payload) });
    authToken = data.token;
    currentUser = data.user;
    document.getElementById('authStatus').textContent = `Signed in as ${data.user.fullName} (${data.user.role})`;
    loadDashboard();
  } catch (err) {
    document.getElementById('authStatus').textContent = err.message;
  }
});

document.getElementById('donorForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = {
    city: fd.get('city'),
    areaLocality: fd.get('areaLocality'),
    bloodGroup: fd.get('bloodGroup'),
    dateOfBirth: fd.get('dateOfBirth'),
    gender: fd.get('gender'),
    whatsappNumber: fd.get('whatsappNumber'),
    firstTimeDonor: !!fd.get('firstTimeDonor'),
    lastDonationDate: fd.get('lastDonationDate') || null,
    isAvailable: !!fd.get('isAvailable'),
    emergencyAvailable: !!fd.get('emergencyAvailable'),
    preferredContactTime: fd.get('preferredContactTime'),
    healthStatus: {
      noChronicDisease: !!fd.get('noChronicDisease'),
      noRecentSurgery: !!fd.get('noRecentSurgery'),
      notPregnant: !!fd.get('notPregnant'),
      noInfectiousDisease: !!fd.get('noInfectiousDisease')
    }
  };

  try {
    await api('/api/donors/register', { method: 'POST', body: JSON.stringify(payload) });
    document.getElementById('donorStatus').textContent = 'Donor profile saved.';
    loadDashboard();
  } catch (err) {
    document.getElementById('donorStatus').textContent = err.message;
  }
});

document.getElementById('requestForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const payload = Object.fromEntries(fd.entries());
  payload.unitsNeeded = Number(payload.unitsNeeded);
  try {
    const data = await api('/api/requests', { method: 'POST', body: JSON.stringify(payload) });
    latestRequestId = data.requestId;
    document.getElementById('requestStatus').textContent = `Request created: ${data.requestId}`;
    await loadMatches(data.requestId);
    loadDashboard();
  } catch (err) {
    document.getElementById('requestStatus').textContent = err.message;
  } finally {
    loadCaptcha('requestForm', 'requestCaptchaQ');
  }
});

async function loadMatches(requestId) {
  try {
    const data = await api(`/api/requests/${requestId}/matches`);
    const html = data.donors.length
      ? `<h4>Top matching donors</h4>${data.donors
          .slice(0, 10)
          .map(
            (d) =>
              `<div class="status"><b>${d.name}</b> | ${d.bloodGroup} | ${d.city}, ${d.area} | ${d.maskedPhone}<br/><button onclick="contactDonor('${requestId}', ${d.donorId})">Contact Donor</button></div>`
          )
          .join('')}`
      : '<div class="status">No donors currently available</div>';
    document.getElementById('matches').innerHTML = html;
  } catch (err) {
    document.getElementById('matches').innerHTML = `<div class="status">${err.message}</div>`;
  }
}

window.contactDonor = async (requestId, donorId) => {
  try {
    const data = await api(`/api/requests/${requestId}/contact/${donorId}`, { method: 'POST' });
    alert(`Contact ${data.donorName}: ${data.donorPhone}`);
  } catch (err) {
    alert(err.message);
  }
};

document.getElementById('compatibilityForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const bloodGroup = new FormData(e.target).get('bloodGroup');
  const data = await api(`/api/compatibility/${bloodGroup}`);
  document.getElementById('compatibilityResult').textContent = `${data.bloodGroup} can receive from: ${data.compatibleDonors.join(', ')}`;
});

async function loadDashboard() {
  const el = document.getElementById('dashboard');
  if (!authToken || !currentUser) {
    el.innerHTML = '<div class="status">Sign in to view dashboard.</div>';
    return;
  }

  if (currentUser.role === 'donor') {
    try {
      const data = await api('/api/donor/dashboard');
      el.innerHTML = `<div class="status"><b>Donor:</b> ${data.donor.fullName}<br/>Availability: ${data.donor.isAvailable ? 'Available' : 'Unavailable'}<br/>Lives saved: ${data.impact.livesSaved}<br/>Next eligibility: ${data.impact.nextEligibilityDate}</div>`;
    } catch (err) {
      el.innerHTML = `<div class="status">${err.message}</div>`;
    }
  } else {
    const data = await api('/api/requests');
    el.innerHTML = `<div class="status">Your requests: ${data.requests.length}${latestRequestId ? `<br/>Latest: ${latestRequestId}` : ''}</div>`;
  }
}

document.getElementById('loadAdmin').addEventListener('click', async () => {
  const target = document.getElementById('adminData');
  try {
    const data = await api('/api/admin/overview');
    target.innerHTML = `<div class="status">Donors: ${data.stats.donors} | Requests: ${data.stats.totalRequests} | Fulfilled: ${data.stats.fulfilled} | Success Rate: ${data.stats.successRate}%</div>${data.requests
      .map((r) => `<div class="status">${r.request_id} - ${r.patient_name} (${r.patient_blood_group}) ${r.city} [${r.urgency_level}] - ${r.status}</div>`)
      .join('')}`;
  } catch (err) {
    target.innerHTML = `<div class="status">${err.message}</div>`;
  }
});

loadCaptcha('signupForm', 'signupCaptchaQ');
loadCaptcha('requestForm', 'requestCaptchaQ');
setLang('en');
loadDashboard();
