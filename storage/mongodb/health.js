// research-infra storage database health (RI-3a). Read-only.
//   mongosh --quiet --norc --nodb --file /opt/ri-storage/health.js
// Authenticates as the application user ri_storage (not root) and checks the deployment
// binding against RI_STORAGE_ID. Prints one JSON line; exit 0 only when healthy.
const fs = require('fs');
const pwd = fs.readFileSync('/run/secrets/mongodb-storage.password', 'utf8').trim();
const out = {ok: false};
try {
  const sdb = connect('mongodb://127.0.0.1:27017/research_storage');
  sdb.auth('ri_storage', pwd);
  out.ping = sdb.runCommand({ping: 1}).ok === 1;
  const doc = sdb.getCollection('deployment').findOne({_id: 'deployment'});
  out.binding = doc ? (doc.storage_id === process.env.RI_STORAGE_ID ? 'match' : 'mismatch') : 'missing';
  out.collections = sdb.getCollectionNames().sort();
  const st = sdb.stats();
  out.data_bytes = st.dataSize;
  out.storage_bytes = st.storageSize;
  out.server_version = sdb.version();
  out.ok = out.ping && out.binding === 'match';
} catch (e) {
  out.error = String(e.codeName || e.name || 'error');
}
print(JSON.stringify(out));
quit(out.ok ? 0 : 1);
