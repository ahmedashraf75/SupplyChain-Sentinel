const express = require('express');
const helmet = require('helmet');
const { formatItem } = require('./utils');
const { checkExternalService } = require('./externalClient');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(helmet());
app.use(express.json());

const sampleItems = [
  { id: 1, name: 'Gateway Service', category: 'network', riskLevel: 'low' },
  { id: 2, name: 'Auth Module', category: 'security', riskLevel: 'medium' }
];

app.get('/', (req, res) => {
  res.json({
    app: 'SupplyChain Sentinel Demo App',
    status: 'running',
    endpoints: ['/health', '/api/items', '/api/external-check']
  });
});

app.get('/health', (req, res) => {
  res.json({ ok: true });
});

app.get('/api/items', (req, res) => {
  const formatted = sampleItems.map(formatItem);
  res.json({ count: formatted.length, items: formatted });
});

app.get('/api/external-check', async (req, res) => {
  const result = await checkExternalService('http://localhost:3001/health');
  res.json(result);
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Demo app listening on http://localhost:${PORT}`);
  });
}

module.exports = app;
