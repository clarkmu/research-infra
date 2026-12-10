// Test client for storage/scripts/db_test.py (RI-3a). Runs in a disposable client container on
// the database's internal network, never on the host. The password, if any, comes from a
// mounted file (PROBE_SECRET_FILE), never from arguments. Prints one JSON line.
const fs = require('fs');
const mode = process.env.PROBE_MODE;
const host = process.env.PROBE_HOST || 'mongodb';
const out = {mode: mode, ok: false};
function attempt(fn) {
  try { return {ok: true, value: fn()}; } catch (e) { return {ok: false, code: e.codeName || e.name || String(e)}; }
}
try {
  const base = 'mongodb://' + host + ':27017/';
  if (mode === 'anonymous') {
    const d = connect(base + 'research_storage');
    out.list_databases = attempt(() => d.adminCommand({listDatabases: 1}).databases.length);
    out.read_binding = attempt(() => d.getCollection('deployment').findOne({_id: 'deployment'}));
    out.insert = attempt(() => d.getCollection('t_anon').insertOne({x: 1}).acknowledged);
    out.ok = true;
  } else {
    const pwd = mode === 'wrong_password' ? 'not-the-password'
      : fs.readFileSync(process.env.PROBE_SECRET_FILE, 'utf8').trim();
    const d = connect(base + 'research_storage');
    out.auth = attempt(() => d.auth('ri_storage', pwd).ok);
    if (mode === 'authorized') {
      const c = d.getCollection('t_ri3a_probe');
      out.insert = attempt(() => c.insertOne({_id: 'probe', at: new Date()}).acknowledged);
      out.find = attempt(() => c.findOne({_id: 'probe'})._id);
      out.drop = attempt(() => c.drop());
      out.binding = attempt(() => d.getCollection('deployment').findOne({_id: 'deployment'}).storage_id);
      // Least privilege: no other database, no administration.
      out.other_db_write = attempt(() => d.getSiblingDB('spark_chat_v2').getCollection('x').insertOne({x: 1}).acknowledged);
      // listDatabases is allowed but filtered to databases with privileges (authorizedDatabases).
      out.admin_list_databases = attempt(() => d.adminCommand({listDatabases: 1}).databases.map(x => x.name).sort());
      out.server_status = attempt(() => d.adminCommand({serverStatus: 1}).ok);
      out.create_user = attempt(() => d.createUser({user: 'evil', pwd: 'x', roles: []}));
    } else if (mode === 'persist_write') {
      out.insert = attempt(() => d.getCollection('t_ri3a_persist').insertOne({_id: 'persist', token: process.env.PROBE_TOKEN}).acknowledged);
    } else if (mode === 'persist_read') {
      out.read = attempt(() => d.getCollection('t_ri3a_persist').findOne({_id: 'persist'}).token);
      out.drop = attempt(() => d.getCollection('t_ri3a_persist').drop());
    }
    out.ok = true;
  }
} catch (e) {
  out.error = e.codeName || e.name || String(e);
}
print(JSON.stringify(out));
