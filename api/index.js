const express = require('express');
const { applySecurityMiddleware, createApiRouter } = require('../app');

const app = express();
applySecurityMiddleware(app);

const apiRouter = createApiRouter();
app.use('/api', apiRouter);
app.use('/', apiRouter);

app.use((req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

module.exports = app;
