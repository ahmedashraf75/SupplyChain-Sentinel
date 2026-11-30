const axios = require('axios');

const httpClient = axios.create({
  timeout: 3000
});

/**
 * Example outbound health check helper (safe offline fallback).
 */
async function checkExternalService(url) {
  try {
    const response = await httpClient.get(url);
    return { reachable: true, status: response.status };
  } catch (err) {
    return { reachable: false, error: err.message };
  }
}

module.exports = { checkExternalService };
