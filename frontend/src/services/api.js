/**
 * API Service - communicates with the QR Security Scanner backend.
 */

import axios from "axios";

const API_BASE = process.env.REACT_APP_API_URL || "http://localhost:8000";

const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
});

/**
 * Scan a QR payload (text/URL) directly.
 * @param {string} payload - Decoded QR content string.
 * @returns {Promise<object>} Security report.
 */
export async function scanText(payload) {
  const form = new FormData();
  form.append("payload", payload);
  const resp = await api.post("/api/scan/text", form);
  return resp.data;
}

/**
 * Scan a QR code from an uploaded image file.
 * @param {File} file - Image file containing a QR code.
 * @returns {Promise<object>} Security report.
 */
export async function scanImage(file) {
  const form = new FormData();
  form.append("file", file);
  const resp = await api.post("/api/scan/image", form);
  return resp.data;
}

/**
 * Fetch the list of past scan reports.
 * @param {number} limit
 * @param {number} offset
 * @returns {Promise<Array>}
 */
export async function getReports(limit = 50, offset = 0) {
  const resp = await api.get("/api/reports", { params: { limit, offset } });
  return resp.data;
}

/**
 * Fetch a single report by ID.
 * @param {number} id
 * @returns {Promise<object>}
 */
export async function getReport(id) {
  const resp = await api.get(`/api/reports/${id}`);
  return resp.data;
}
