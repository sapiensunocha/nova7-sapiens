import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';

const API_BASE = import.meta.env.VITE_API_URL || 'https://nova7-backend-382117221028.us-central1.run.app';

const STEPS = [
  'Legal Identity',
  'Contact & Address',
  'Professional Profile',
  'Sales Capacity',
  'References',
  'Emergency Contact',
  'System Understanding',
  'Declarations',
  'Review & Submit',
];

const LANGUAGES = ['English', 'French', 'Spanish', 'Portuguese', 'Arabic', 'Swahili', 'Lingala', 'Hausa', 'Amharic', 'Chinese', 'Russian', 'German', 'Other'];
const REGIONS = ['Sub-Saharan Africa', 'North Africa', 'West Africa', 'East Africa', 'Central Africa', 'Southern Africa', 'Middle East', 'Europe', 'North America', 'Latin America', 'Asia Pacific', 'South Asia', 'Global'];
const INDUSTRIES = ['Mining & Exploration', 'Oil & Gas', 'Government / Regulation', 'Finance & Investment', 'Humanitarian / NGO', 'Environmental Consulting', 'Engineering & Construction', 'Technology', 'Other'];
const CUSTOMER_TYPES = ['Mining Companies', 'Junior Explorers', 'Investors & Funds', 'Government Agencies', 'NGOs & Aid Organisations', 'Universities & Research', 'Environmental Firms', 'Other'];

const initialForm = {
  full_legal_name: '', date_of_birth: '', nationality: '', passport_number: '',
  passport_country: '', id_number: '',
  email: '', phone: '', whatsapp: '', address_line1: '', address_line2: '',
  city: '', country: '', postal_code: '',
  languages: [], regions: [], industries: [], linkedin_url: '',
  current_employer: '', years_experience: '',
  customer_types: [], monthly_estimate: '', value_proposition: '',
  system_understanding: '',
  ref1_name: '', ref1_title: '', ref1_company: '', ref1_email: '', ref1_phone: '', ref1_relationship: '',
  ref2_name: '', ref2_title: '', ref2_company: '', ref2_email: '', ref2_phone: '', ref2_relationship: '',
  emergency_name: '', emergency_relationship: '', emergency_phone: '', emergency_email: '',
  decl_no_criminal: false, decl_no_fraud: false, decl_no_corruption: false,
  decl_no_conflict: false, decl_support_policy: false, decl_data_consent: false,
  cv_url: '',
};

function MultiSelect({ options, value, onChange, label }) {
  const toggle = (opt) => onChange(value.includes(opt) ? value.filter(x => x !== opt) : [...value, opt]);
  return (
    <div>
      <label className="block text-sm text-gray-400 mb-2">{label}</label>
      <div className="flex flex-wrap gap-2">
        {options.map(opt => (
          <button key={opt} type="button"
            onClick={() => toggle(opt)}
            className={`px-3 py-1 rounded-full text-xs border transition ${
              value.includes(opt)
                ? 'bg-cyan-500 border-cyan-500 text-black font-bold'
                : 'bg-gray-800 border-gray-600 text-gray-300 hover:border-cyan-400'
            }`}>
            {opt}
          </button>
        ))}
      </div>
    </div>
  );
}

function Field({ label, name, type = 'text', value, onChange, required, hint }) {
  return (
    <div>
      <label className="block text-sm text-gray-400 mb-1">{label}{required && <span className="text-red-400 ml-1">*</span>}</label>
      <input
        type={type} name={name} value={value || ''} onChange={onChange} required={required}
        className="w-full bg-gray-800 border border-gray-600 rounded px-3 py-2 text-white text-sm focus:border-cyan-400 outline-none"
      />
      {hint && <p className="text-xs text-gray-500 mt-1">{hint}</p>}
    </div>
  );
}

export default function RepresentativeApply() {
  const navigate = useNavigate();
  const [step, setStep] = useState(0);
  const [form, setForm] = useState(initialForm);
  const [cvFile, setCvFile] = useState(null);
  const [cvUploading, setCvUploading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState('');
  const fileRef = useRef();

  const set = (e) => setForm(f => ({ ...f, [e.target.name]: e.target.value }));
  const setArr = (name) => (val) => setForm(f => ({ ...f, [name]: val }));
  const setChk = (e) => setForm(f => ({ ...f, [e.target.name]: e.target.checked }));

  const uploadCv = async (file) => {
    setCvUploading(true);
    try {
      const urlRes = await fetch(`${API_BASE}/api/representative/cv-upload-url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: form.email }),
      });
      const { upload_url, path } = await urlRes.json();
      if (!upload_url) throw new Error('Could not get upload URL');
      await fetch(upload_url, { method: 'PUT', body: file, headers: { 'Content-Type': 'application/pdf' } });
      setForm(f => ({ ...f, cv_url: path }));
    } catch (e) {
      setError(`CV upload failed: ${e.message}`);
    }
    setCvUploading(false);
  };

  const handleSubmit = async () => {
    setSubmitting(true);
    setError('');
    try {
      const res = await fetch(`${API_BASE}/api/representative/apply`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, years_experience: form.years_experience ? parseInt(form.years_experience) : null, monthly_estimate: form.monthly_estimate ? parseInt(form.monthly_estimate) : null }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Submission failed');
      setSubmitted(true);
    } catch (e) {
      setError(e.message);
    }
    setSubmitting(false);
  };

  if (submitted) return (
    <div className="min-h-screen bg-gray-950 text-white flex items-center justify-center p-6">
      <div className="max-w-lg text-center space-y-4">
        <div className="text-5xl">✅</div>
        <h1 className="text-2xl font-bold text-cyan-400">Application Submitted</h1>
        <p className="text-gray-300">Thank you for applying to become a Xeltis Sales Representative. Your application is under review. You will receive an email notification once a decision is made.</p>
        <p className="text-sm text-gray-500">Track your status at <span className="text-cyan-400">app.xeltis.org/representative/status</span></p>
        <button onClick={() => navigate('/')} className="mt-4 px-6 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-bold">Back to Home</button>
      </div>
    </div>
  );

  const stepContent = [
    // Step 0: Legal Identity
    <div className="space-y-4">
      <Field label="Full Legal Name (as on passport)" name="full_legal_name" value={form.full_legal_name} onChange={set} required />
      <Field label="Date of Birth" name="date_of_birth" type="date" value={form.date_of_birth} onChange={set} required />
      <div className="grid grid-cols-2 gap-4">
        <Field label="Nationality" name="nationality" value={form.nationality} onChange={set} required />
        <Field label="Country of Passport" name="passport_country" value={form.passport_country} onChange={set} required />
      </div>
      <div className="grid grid-cols-2 gap-4">
        <Field label="Passport Number" name="passport_number" value={form.passport_number} onChange={set} required />
        <Field label="National ID Number (optional)" name="id_number" value={form.id_number} onChange={set} />
      </div>
    </div>,

    // Step 1: Contact & Address
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <Field label="Email Address" name="email" type="email" value={form.email} onChange={set} required />
        <Field label="Phone (with country code)" name="phone" value={form.phone} onChange={set} required />
      </div>
      <div className="grid grid-cols-2 gap-4">
        <Field label="WhatsApp (optional)" name="whatsapp" value={form.whatsapp} onChange={set} />
        <Field label="Country of Residence" name="country" value={form.country} onChange={set} required />
      </div>
      <Field label="Address Line 1" name="address_line1" value={form.address_line1} onChange={set} required />
      <Field label="Address Line 2 (optional)" name="address_line2" value={form.address_line2} onChange={set} />
      <div className="grid grid-cols-2 gap-4">
        <Field label="City" name="city" value={form.city} onChange={set} required />
        <Field label="Postal Code" name="postal_code" value={form.postal_code} onChange={set} />
      </div>
    </div>,

    // Step 2: Professional Profile
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-4">
        <Field label="Current Employer" name="current_employer" value={form.current_employer} onChange={set} />
        <Field label="Years of Experience" name="years_experience" type="number" value={form.years_experience} onChange={set} />
      </div>
      <Field label="LinkedIn Profile URL (optional)" name="linkedin_url" value={form.linkedin_url} onChange={set} />
      <MultiSelect label="Languages Spoken *" options={LANGUAGES} value={form.languages} onChange={setArr('languages')} />
      <MultiSelect label="Geographic Regions of Activity *" options={REGIONS} value={form.regions} onChange={setArr('regions')} />
      <MultiSelect label="Industries You Operate In *" options={INDUSTRIES} value={form.industries} onChange={setArr('industries')} />
      <div>
        <label className="block text-sm text-gray-400 mb-1">Upload Your CV (PDF) *</label>
        <div className="flex items-center gap-3">
          <button type="button" onClick={() => fileRef.current?.click()}
            className="px-4 py-2 bg-gray-700 hover:bg-gray-600 text-white text-sm rounded border border-gray-500">
            {cvFile ? cvFile.name : 'Choose PDF file'}
          </button>
          {cvFile && !form.cv_url && (
            <button type="button" onClick={() => uploadCv(cvFile)} disabled={cvUploading}
              className="px-4 py-2 bg-cyan-700 hover:bg-cyan-600 text-white text-sm rounded">
              {cvUploading ? 'Uploading...' : 'Upload'}
            </button>
          )}
          {form.cv_url && <span className="text-green-400 text-sm">✓ Uploaded</span>}
        </div>
        <input ref={fileRef} type="file" accept=".pdf" className="hidden"
          onChange={e => { setCvFile(e.target.files[0]); }} />
        <p className="text-xs text-gray-500 mt-1">PDF only. Max 10MB. Must upload before submitting.</p>
      </div>
    </div>,

    // Step 3: Sales Capacity
    <div className="space-y-5">
      <MultiSelect label="Types of Customers You Can Bring *" options={CUSTOMER_TYPES} value={form.customer_types} onChange={setArr('customer_types')} />
      <Field label="Estimated Clients Per Month" name="monthly_estimate" type="number" value={form.monthly_estimate} onChange={set}
        hint="Realistic estimate of new client introductions you can facilitate per month" />
      <div>
        <label className="block text-sm text-gray-400 mb-1">Your Value Proposition (optional)</label>
        <textarea name="value_proposition" value={form.value_proposition} onChange={set} rows={3}
          placeholder="What specific network, expertise, or resources do you bring?"
          className="w-full bg-gray-800 border border-gray-600 rounded px-3 py-2 text-white text-sm focus:border-cyan-400 outline-none resize-none" />
      </div>
    </div>,

    // Step 4: References
    <div className="space-y-6">
      <div>
        <h3 className="text-cyan-400 font-semibold mb-3">Reference 1</h3>
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-4">
            <Field label="Full Name" name="ref1_name" value={form.ref1_name} onChange={set} required />
            <Field label="Title / Position" name="ref1_title" value={form.ref1_title} onChange={set} required />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Company / Organisation" name="ref1_company" value={form.ref1_company} onChange={set} required />
            <Field label="Relationship to You" name="ref1_relationship" value={form.ref1_relationship} onChange={set} required />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Email" name="ref1_email" type="email" value={form.ref1_email} onChange={set} required />
            <Field label="Phone" name="ref1_phone" value={form.ref1_phone} onChange={set} required />
          </div>
        </div>
      </div>
      <div className="border-t border-gray-700 pt-4">
        <h3 className="text-cyan-400 font-semibold mb-3">Reference 2</h3>
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-4">
            <Field label="Full Name" name="ref2_name" value={form.ref2_name} onChange={set} required />
            <Field label="Title / Position" name="ref2_title" value={form.ref2_title} onChange={set} required />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Company / Organisation" name="ref2_company" value={form.ref2_company} onChange={set} required />
            <Field label="Relationship to You" name="ref2_relationship" value={form.ref2_relationship} onChange={set} required />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <Field label="Email" name="ref2_email" type="email" value={form.ref2_email} onChange={set} required />
            <Field label="Phone" name="ref2_phone" value={form.ref2_phone} onChange={set} required />
          </div>
        </div>
      </div>
    </div>,

    // Step 5: Emergency Contact
    <div className="space-y-4">
      <p className="text-sm text-gray-400">Emergency contact information is collected for administrative purposes and will never be shared without your consent.</p>
      <Field label="Emergency Contact Full Name" name="emergency_name" value={form.emergency_name} onChange={set} required />
      <div className="grid grid-cols-2 gap-4">
        <Field label="Relationship" name="emergency_relationship" value={form.emergency_relationship} onChange={set} required />
        <Field label="Phone" name="emergency_phone" value={form.emergency_phone} onChange={set} required />
      </div>
      <Field label="Email (optional)" name="emergency_email" type="email" value={form.emergency_email} onChange={set} />
    </div>,

    // Step 6: System Understanding
    <div className="space-y-4">
      <div className="bg-gray-900 border border-cyan-800 rounded p-4 text-sm text-gray-300 space-y-2">
        <p className="font-semibold text-cyan-400">About Xeltis</p>
        <p>Xeltis is an AI-powered mineral intelligence platform. It uses satellite data, machine learning, and geological models to generate prospectivity assessments and formal mineral reports (JORC, NI 43-101) for exploration companies, governments, and investors.</p>
        <p>Key point: <strong>Xeltis does NOT provide technical support, consulting, or operational services unless a formal signed service contract is in place.</strong> Representatives must never commit to support on behalf of Xeltis.</p>
      </div>
      <div>
        <label className="block text-sm text-gray-400 mb-1">
          In your own words, explain what Xeltis does and what value it offers to clients. *
          <span className="block text-xs mt-1 text-gray-500">Minimum 100 words. This helps us confirm you understand the platform before representing it.</span>
        </label>
        <textarea name="system_understanding" value={form.system_understanding} onChange={set} rows={6}
          placeholder="Describe what Xeltis does, who it is for, and what problem it solves..."
          className="w-full bg-gray-800 border border-gray-600 rounded px-3 py-2 text-white text-sm focus:border-cyan-400 outline-none resize-none" />
        <p className="text-xs text-gray-500 mt-1">{form.system_understanding.split(/\s+/).filter(Boolean).length} words</p>
      </div>
    </div>,

    // Step 7: Declarations
    <div className="space-y-4">
      <p className="text-sm text-gray-400">Please read and confirm each declaration. All declarations are required to submit your application.</p>
      {[
        { name: 'decl_no_criminal', label: 'I confirm that I have no criminal record and have never been convicted of any offence.' },
        { name: 'decl_no_fraud', label: 'I confirm that I have never been involved in financial fraud, embezzlement, or any form of financial misconduct.' },
        { name: 'decl_no_corruption', label: 'I confirm that I have never been involved in bribery, corruption, or violation of anti-corruption laws.' },
        { name: 'decl_no_conflict', label: 'I confirm that I have no undisclosed conflict of interest with Xeltis or its clients.' },
        { name: 'decl_support_policy', label: 'I understand and accept that Xeltis provides NO technical support, consulting, or operational assistance unless a formal signed service contract is in place with the client. I will NOT make any commitment on behalf of Xeltis regarding support, customisation, or service levels.' },
        { name: 'decl_data_consent', label: 'I consent to Xeltis collecting, storing, and processing my personal data as provided in this application for the purpose of evaluating my candidacy as a sales representative.' },
      ].map(({ name, label }) => (
        <label key={name} className={`flex gap-3 p-3 rounded border cursor-pointer transition ${
          form[name] ? 'border-cyan-600 bg-cyan-950/30' : 'border-gray-700 hover:border-gray-500'
        }`}>
          <input type="checkbox" name={name} checked={form[name]} onChange={setChk} className="mt-0.5 accent-cyan-500 w-4 h-4 flex-shrink-0" />
          <span className="text-sm text-gray-200">{label}</span>
        </label>
      ))}
    </div>,

    // Step 8: Review & Submit
    <div className="space-y-5">
      <p className="text-sm text-gray-400">Please review your application before submitting. You cannot edit it after submission.</p>
      <div className="bg-gray-900 rounded border border-gray-700 divide-y divide-gray-800 text-sm">
        {[
          ['Full Legal Name', form.full_legal_name],
          ['Email', form.email],
          ['Phone', form.phone],
          ['Nationality', form.nationality],
          ['Country', form.country],
          ['Languages', (form.languages || []).join(', ')],
          ['Regions', (form.regions || []).join(', ')],
          ['Reference 1', `${form.ref1_name} (${form.ref1_company})`],
          ['Reference 2', `${form.ref2_name} (${form.ref2_company})`],
          ['CV', form.cv_url ? '✓ Uploaded' : '⚠️ Not uploaded'],
          ['Declarations', Object.keys(form).filter(k => k.startsWith('decl_') && form[k]).length + '/6 accepted'],
        ].map(([k, v]) => (
          <div key={k} className="flex justify-between px-4 py-2">
            <span className="text-gray-400">{k}</span>
            <span className="text-white max-w-xs text-right truncate">{v || '—'}</span>
          </div>
        ))}
      </div>
      {!form.cv_url && (
        <div className="bg-yellow-950 border border-yellow-700 rounded p-3 text-yellow-300 text-sm">
          ⚠️ You have not uploaded your CV. Please go back to Step 3 and upload a PDF.
        </div>
      )}
    </div>,
  ];

  const canAdvance = () => {
    if (step === 0) return form.full_legal_name && form.date_of_birth && form.nationality && form.passport_number && form.passport_country;
    if (step === 1) return form.email && form.phone && form.address_line1 && form.city && form.country;
    if (step === 2) return form.languages.length > 0 && form.regions.length > 0 && form.industries.length > 0;
    if (step === 3) return form.customer_types.length > 0;
    if (step === 4) return form.ref1_name && form.ref1_email && form.ref1_phone && form.ref2_name && form.ref2_email && form.ref2_phone;
    if (step === 5) return form.emergency_name && form.emergency_relationship && form.emergency_phone;
    if (step === 6) return form.system_understanding.split(/\s+/).filter(Boolean).length >= 100;
    if (step === 7) return Object.keys(form).filter(k => k.startsWith('decl_')).every(k => form[k]);
    return true;
  };

  return (
    <div className="min-h-screen bg-gray-950 text-white">
      {/* Header */}
      <div className="bg-gray-900 border-b border-gray-800 px-6 py-4 flex items-center gap-4">
        <img src="/xeltis-logo.png" alt="Xeltis" className="h-8" />
        <div>
          <h1 className="font-bold text-white">Sales Representative Application</h1>
          <p className="text-xs text-gray-400">Xeltis Mineral Intelligence Platform</p>
        </div>
      </div>

      <div className="max-w-3xl mx-auto px-6 py-8">
        {/* Progress bar */}
        <div className="mb-8">
          <div className="flex justify-between text-xs text-gray-500 mb-1">
            <span>Step {step + 1} of {STEPS.length}</span>
            <span>{STEPS[step]}</span>
          </div>
          <div className="h-1.5 bg-gray-800 rounded-full overflow-hidden">
            <div className="h-full bg-cyan-500 rounded-full transition-all duration-300"
              style={{ width: `${((step + 1) / STEPS.length) * 100}%` }} />
          </div>
          <div className="flex mt-2 gap-1">
            {STEPS.map((s, i) => (
              <div key={i} className={`flex-1 h-1 rounded-full transition-all ${i <= step ? 'bg-cyan-500' : 'bg-gray-700'}`} />
            ))}
          </div>
        </div>

        {/* Step title */}
        <h2 className="text-xl font-bold text-cyan-400 mb-6">{STEPS[step]}</h2>

        {/* Step content */}
        <div className="mb-8">
          {stepContent[step]}
        </div>

        {/* Error */}
        {error && (
          <div className="mb-4 bg-red-950 border border-red-700 rounded p-3 text-red-300 text-sm">{error}</div>
        )}

        {/* Navigation */}
        <div className="flex justify-between items-center">
          <button
            type="button"
            onClick={() => { setStep(s => s - 1); setError(''); }}
            disabled={step === 0}
            className="px-5 py-2 bg-gray-700 hover:bg-gray-600 text-white rounded disabled:opacity-30">
            ← Back
          </button>

          {step < STEPS.length - 1 ? (
            <button
              type="button"
              onClick={() => { if (canAdvance()) { setStep(s => s + 1); setError(''); } else setError('Please complete all required fields before continuing.'); }}
              className="px-6 py-2 bg-cyan-600 hover:bg-cyan-500 text-white font-bold rounded">
              Continue →
            </button>
          ) : (
            <button
              type="button"
              onClick={handleSubmit}
              disabled={submitting || !form.cv_url}
              className="px-8 py-2 bg-green-600 hover:bg-green-500 text-white font-bold rounded disabled:opacity-40">
              {submitting ? 'Submitting...' : 'Submit Application'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
