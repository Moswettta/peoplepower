/**
 * Form 34A extraction helpers.
 * - extractFromImage: optional OCR (Tesseract if installed)
 * - parseVoteFields: regex heuristics on OCR text
 * - validateVoteTotals: candidate votes must sum to total valid
 *
 * Production: wire Google Cloud Vision, AWS Textract, or Gemini Vision
 * by setting OCR_PROVIDER and the relevant API key env vars.
 */

const fs = require('fs');

/**
 * Validate that candidate votes sum correctly.
 * Returns { ok, totalValid, message }.
 */
function validateVoteTotals({ ruto, odinga, other, rejected, declaredTotal }) {
  const a = Math.max(0, parseInt(ruto, 10) || 0);
  const b = Math.max(0, parseInt(odinga, 10) || 0);
  const c = Math.max(0, parseInt(other, 10) || 0);
  const rej = Math.max(0, parseInt(rejected, 10) || 0);
  const sum = a + b + c;

  if (sum > 5000) {
    return { ok: false, totalValid: sum, message: 'Total votes exceed reasonable station limit' };
  }

  if (declaredTotal !== undefined && declaredTotal !== null && String(declaredTotal).trim() !== '') {
    const declared = Math.max(0, parseInt(declaredTotal, 10) || 0);
    if (declared !== sum) {
      return {
        ok: false,
        totalValid: sum,
        message:
          'Candidate votes (' +
          sum +
          ') do not match declared total valid votes (' +
          declared +
          ')'
      };
    }
  }

  return { ok: true, totalValid: sum, rejected: rej, message: null };
}

/**
 * Pull likely vote numbers from OCR plain text.
 * Heuristic only — always require human confirmation before accepting.
 */
function parseVoteFields(text) {
  if (!text || typeof text !== 'string') {
    return { raw: '', candidates: [], notes: 'No text provided' };
  }

  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const numbers = [];
  const numRe = /\b(\d{1,5})\b/g;
  for (const line of lines) {
    let m;
    while ((m = numRe.exec(line)) !== null) {
      numbers.push({ value: parseInt(m[1], 10), line });
    }
  }

  return {
    raw: text.slice(0, 4000),
    numbers: numbers.slice(0, 40),
    notes:
      'OCR is advisory. Agents must verify figures against the physical Form 34A before submitting.'
  };
}

/**
 * Attempt OCR on an image file path.
 * Uses tesseract.js if available; otherwise returns a clear unsupported response.
 */
async function extractFromImage(filePath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { ok: false, error: 'File not found', text: '', fields: null };
  }

  const provider = (process.env.OCR_PROVIDER || 'tesseract').toLowerCase();

  if (provider === 'google' || provider === 'gemini' || provider === 'textract') {
    return {
      ok: false,
      error:
        'OCR_PROVIDER=' +
        provider +
        ' is configured but API integration is not wired in this MVP. Use manual entry or install tesseract.js.',
      text: '',
      fields: null
    };
  }

  let Tesseract;
  try {
    Tesseract = require('tesseract.js');
  } catch (err) {
    return {
      ok: false,
      error:
        'tesseract.js is not installed. Run: npm install tesseract.js  — or enter votes manually.',
      text: '',
      fields: null
    };
  }

  try {
    const result = await Tesseract.recognize(filePath, 'eng', {
      logger: () => {}
    });
    const text = (result && result.data && result.data.text) || '';
    const fields = parseVoteFields(text);
    return { ok: true, text, fields, confidence: result.data.confidence || null };
  } catch (err) {
    return { ok: false, error: 'OCR failed: ' + (err.message || 'unknown'), text: '', fields: null };
  }
}

module.exports = {
  validateVoteTotals,
  parseVoteFields,
  extractFromImage
};
