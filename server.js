// ==============================================================================
// CYBERSENTINEL // BLACKSITE ZERO
// Production-Grade Standalone Command & Intelligence API Server
// Zero-Dependency, Native Node.js Architecture
// ==============================================================================

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');

const db = require('./lib/db');
const mlEngine = require('./lib/ml_engine');
const honeypotSim = require('./lib/honeypot_sim');
const threatIntel = require('./lib/threat_intel');
const reportGen = require('./lib/report_generator');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

// SSE Client Subscriptions
const sseClients = new Set();

// Broadcast event to all active SSE client streams
function broadcastSSE(eventType, data) {
  const payload = `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch (e) {
      sseClients.delete(client);
    }
  }
}

// Background event generator for realistic live stream simulation
setInterval(() => {
  if (sseClients.size > 0 && db.getConfig().simulation_active) {
    // Generate gentle periodic live telemetry every 12 seconds
    const stats = db.getStats();
    broadcastSSE('heartbeat', {
      timestamp: new Date().toISOString(),
      activeClients: sseClients.size,
      totalEvents: stats.totalEvents,
      status: 'NOMINAL'
    });
  }
}, 12000);

// Helper: send JSON response
function sendJSON(res, statusCode, data) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Requested-With'
  });
  res.end(JSON.stringify(data));
}

// Helper: parse request body as JSON
function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk.toString();
      if (body.length > 2 * 1024 * 1024) { // 2MB limit
        reject(new Error('Payload Too Large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (err) {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

// Main Request Handler
async function handleRequest(req, res) {
  const parsedUrl = new URL(req.url, 'http://127.0.0.1:3000');
  const pathname = parsedUrl.pathname;
  const method = req.method.toUpperCase();

  // Handle CORS Preflight
  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Requested-With'
    });
    return res.end();
  }

  // ==========================================
  // REST API ROUTING
  // ==========================================

  // --- SSE STREAM ---
  if (pathname === '/api/events/stream' && method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': '*'
    });
    res.write(`data: ${JSON.stringify({ type: 'CONNECTED', message: 'Blacksite Zero Real-Time Event Bus Connected' })}\n\n`);
    sseClients.add(res);

    req.on('close', () => {
      sseClients.delete(res);
    });
    return;
  }

  // --- STATS ---
  if (pathname === '/api/stats' && method === 'GET') {
    const stats = db.getStats();
    return sendJSON(res, 200, { success: true, ...stats });
  }

  // --- HEALTH / STATUS ALIASES ---
  if ((pathname === '/api/health' || pathname === '/api/system/status') && method === 'GET') {
    const stats = db.getStats();
    return sendJSON(res, 200, { status: 'HEALTHY', success: true, system: stats.systemInfo });
  }

  // --- EVENTS ---
  if (pathname === '/api/events' && method === 'GET') {
    const result = db.getEvents({
      page: parsedUrl.searchParams.get('page') || 1,
      limit: parsedUrl.searchParams.get('limit') || 50,
      search: parsedUrl.searchParams.get('search') || '',
      severity: parsedUrl.searchParams.get('severity') || '',
      protocol: parsedUrl.searchParams.get('protocol') || '',
      classification: parsedUrl.searchParams.get('classification') || '',
      sort: parsedUrl.searchParams.get('sort') || 'desc'
    });
    return sendJSON(res, 200, { success: true, ...result });
  }

  if (pathname === '/api/events/export' && method === 'GET') {
    const format = parsedUrl.searchParams.get('format') || 'csv';
    if (format === 'json') {
      const allEvents = db.getEvents({ limit: 5000 }).events;
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Content-Disposition': 'attachment; filename="cybersentinel_events.json"'
      });
      return res.end(JSON.stringify(allEvents, null, 2));
    } else {
      const csvData = reportGen.generateCSV('events');
      res.writeHead(200, {
        'Content-Type': 'text/csv',
        'Content-Disposition': 'attachment; filename="cybersentinel_events.csv"'
      });
      return res.end(csvData);
    }
  }

  const eventMatch = pathname.match(/^\/api\/events\/([a-zA-Z0-9_-]+)$/);
  if (eventMatch && method === 'GET') {
    const event = db.getEventById(eventMatch[1]);
    if (!event) return sendJSON(res, 404, { success: false, error: 'Event not found' });
    return sendJSON(res, 200, { success: true, event });
  }

  if (pathname === '/api/events' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const newEvent = db.insertEvent(body);
      broadcastSSE('event', newEvent);
      return sendJSON(res, 201, { success: true, event: newEvent });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  // --- INCIDENTS ---
  if (pathname === '/api/incidents' && method === 'GET') {
    const incidents = db.getIncidents();
    return sendJSON(res, 200, { success: true, incidents });
  }

  const incidentMatch = pathname.match(/^\/api\/incidents\/([a-zA-Z0-9_-]+)$/);
  if (incidentMatch && method === 'GET') {
    const incident = db.getIncidentById(incidentMatch[1]);
    if (!incident) return sendJSON(res, 404, { success: false, error: 'Incident not found' });
    return sendJSON(res, 200, { success: true, incident });
  }

  const incidentStatusMatch = pathname.match(/^\/api\/incidents\/([a-zA-Z0-9_-]+)\/status$/);
  if (incidentStatusMatch && method === 'PATCH') {
    try {
      const body = await parseBody(req);
      const updated = db.updateIncidentStatus(incidentStatusMatch[1], body.status);
      if (!updated) return sendJSON(res, 404, { success: false, error: 'Incident not found' });
      broadcastSSE('incident_updated', updated);
      return sendJSON(res, 200, { success: true, incident: updated });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  const incidentNoteMatch = pathname.match(/^\/api\/incidents\/([a-zA-Z0-9_-]+)\/notes$/);
  if (incidentNoteMatch && method === 'POST') {
    try {
      const body = await parseBody(req);
      const note = db.addIncidentNote(incidentNoteMatch[1], body.author, body.text);
      if (!note) return sendJSON(res, 404, { success: false, error: 'Incident not found' });
      return sendJSON(res, 201, { success: true, note });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  if (pathname === '/api/incidents' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const newInc = db.createIncident(body);
      broadcastSSE('incident_created', newInc);
      return sendJSON(res, 201, { success: true, incident: newInc });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  // --- HONEYPOT LAB ---
  if (pathname === '/api/honeypot/scenarios' && method === 'GET') {
    return sendJSON(res, 200, { success: true, scenarios: honeypotSim.getScenarios() });
  }

  if (pathname === '/api/honeypot/terminal' && method === 'GET') {
    return sendJSON(res, 200, { success: true, logs: honeypotSim.getTerminalLogs() });
  }

  if (pathname === '/api/honeypot/trigger' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const simResult = honeypotSim.triggerScenario(body.scenario);
      // broadcast new events
      simResult.events.forEach(evt => broadcastSSE('event', evt));
      return sendJSON(res, 200, simResult);
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  // --- AI & ML MODELS ---
  if (pathname === '/api/ml/models' && method === 'GET') {
    return sendJSON(res, 200, { success: true, models: mlEngine.getAllModels() });
  }

  if (pathname === '/api/ml/model-info' && method === 'GET') {
    const modelName = parsedUrl.searchParams.get('model') || 'Sentinel-Forest v2.4';
    return sendJSON(res, 200, { success: true, model: mlEngine.getModelInfo(modelName) });
  }

  if (pathname === '/api/ml/predict' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const prediction = mlEngine.predictThreatVector(body.vector, body.model);
      return sendJSON(res, 200, { success: true, prediction });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  // --- THREAT INTELLIGENCE ---
  if (pathname === '/api/threat-intel/providers' && method === 'GET') {
    return sendJSON(res, 200, { success: true, providers: threatIntel.getProviders() });
  }

  if (pathname === '/api/threat-intel/lookup' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const lookupResult = await threatIntel.lookup(body.query, body.provider || 'all');
      return sendJSON(res, 200, { success: true, ...lookupResult });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  if (pathname === '/api/threat-intel/config' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const updateResult = threatIntel.updateProviderConfig(body.provider, body.apiKey);
      return sendJSON(res, 200, updateResult);
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  // --- FORENSICS & SESSIONS ---
  const sessionMatch = pathname.match(/^\/api\/forensics\/session\/([a-zA-Z0-9_-]+)$/);
  if (sessionMatch && method === 'GET') {
    const timeline = db.getSessionTimeline(sessionMatch[1]);
    return sendJSON(res, 200, { success: true, sessionId: sessionMatch[1], events: timeline });
  }

  if (pathname === '/api/forensics/trends' && method === 'GET') {
    const heatmap = db.getForensicsTrends();
    return sendJSON(res, 200, { success: true, heatmap });
  }

  // --- BLACKBOX ATTACK REPLAY ---
  if (pathname === '/api/blackbox/sessions' && method === 'GET') {
    const sessions = db.getBlackboxSessions();
    return sendJSON(res, 200, { success: true, sessions });
  }

  const blackboxMatch = pathname.match(/^\/api\/blackbox\/session\/([a-zA-Z0-9_-]+)$/);
  if (blackboxMatch && method === 'GET') {
    const session = db.getBlackboxSession(blackboxMatch[1]);
    if (!session) return sendJSON(res, 404, { success: false, error: 'Session replay not found' });
    return sendJSON(res, 200, { success: true, session });
  }

  // --- REPORTS ---
  if (pathname === '/api/reports/executive' && method === 'GET') {
    const report = reportGen.generateExecutiveReport();
    return sendJSON(res, 200, { success: true, report });
  }

  if (pathname === '/api/reports/technical' && method === 'GET') {
    const report = reportGen.generateTechnicalReport();
    return sendJSON(res, 200, { success: true, report });
  }

  if (pathname === '/api/reports/export' && method === 'GET') {
    const type = parsedUrl.searchParams.get('type') || 'events';
    const csvData = reportGen.generateCSV(type);
    res.writeHead(200, {
      'Content-Type': 'text/csv',
      'Content-Disposition': `attachment; filename="blacksite_zero_${type}_report.csv"`
    });
    return res.end(csvData);
  }

  // --- SYSTEM CONFIG ---
  if (pathname === '/api/config' && method === 'GET') {
    const config = db.getConfig();
    // Return masked keys for security
    const sanitized = {
      ...config,
      api_keys: {
        abuseipdb: config.api_keys.abuseipdb ? '••••••••' + config.api_keys.abuseipdb.slice(-4) : '',
        virustotal: config.api_keys.virustotal ? '••••••••' + config.api_keys.virustotal.slice(-4) : '',
        urlhaus: config.api_keys.urlhaus ? '••••••••' + config.api_keys.urlhaus.slice(-4) : ''
      }
    };
    return sendJSON(res, 200, { success: true, config: sanitized });
  }

  if (pathname === '/api/config' && method === 'POST') {
    try {
      const body = await parseBody(req);
      const updated = db.updateConfig(body);
      return sendJSON(res, 200, { success: true, config: updated });
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message });
    }
  }

  if (pathname === '/api/system/reset-demo' && method === 'POST') {
    db.reseed();
    broadcastSSE('system_reset', { message: 'Intelligence database reseeded' });
    return sendJSON(res, 200, { success: true, message: 'Database reseeded successfully' });
  }

  // Handle unmatched API endpoints with 404 JSON (prevent falling through to SPA index.html)
  if (pathname.startsWith('/api/')) {
    return sendJSON(res, 404, { success: false, error: 'API endpoint not found' });
  }

  // ==========================================
  // STATIC FILE SERVING
  // ==========================================
  let filePath = path.join(PUBLIC_DIR, pathname === '/' ? 'index.html' : pathname);

  // Security check: prevent directory traversal
  const normalized = path.normalize(filePath);
  if (!normalized.startsWith(PUBLIC_DIR)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Access Denied');
  }

  fs.stat(normalized, (err, stats) => {
    if (err || !stats.isFile()) {
      // Fallback for SPA routing to index.html
      const fallback = path.join(PUBLIC_DIR, 'index.html');
      fs.readFile(fallback, (fallbackErr, content) => {
        if (fallbackErr) {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          return res.end('CYBERSENTINEL 404: Asset Not Found');
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(content);
      });
      return;
    }

    const ext = path.extname(normalized).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';

    fs.readFile(normalized, (readErr, content) => {
      if (readErr) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        return res.end('500 Server Error Reading File');
      }
      res.writeHead(200, { 'Content-Type': contentType });
      res.end(content);
    });
  });
}

const server = http.createServer(handleRequest);

if (require.main === module) {
  server.listen(PORT, '127.0.0.1', () => {
    console.log(`====================================================`);
    console.log(`CYBERSENTINEL // BLACKSITE ZERO SERVER READY`);
    console.log(`Command Center URL: http://127.0.0.1:${PORT}`);
    console.log(`Classification: TOP SECRET // BLACKSITE ZERO`);
    console.log(`Tagline: "THE DIGITAL BATTLEFIELD NEVER SLEEPS."`);
    console.log(`====================================================`);
  });
}

module.exports = {
  server,
  handleRequest
};
