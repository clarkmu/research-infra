// research-infra storage database configuration (RI-3a). Idempotent.
// Run by `ri-storage db configure` inside the mongodb container:
//   mongosh --quiet --norc --nodb --file /opt/ri-storage/configure.js
// Secrets are read from the Compose secret files, never from arguments or the environment,
// so they never appear in a process list, a log or `docker inspect`.
//
// It ensures exactly:
//   * user ri_storage in database research_storage, role readWrite on research_storage only
//     (SCRAM-SHA-256), with the current password from the secret file;
//   * one document research_storage.deployment {_id: "deployment"} binding this database to
//     the persistent root's storage_id (RI_STORAGE_ID): a database paired with the wrong
//     storage root is refused (exit 3), the database analogue of the root marker.
// It creates no other collection (D-54: no speculative collections, no file inventory).
const fs = require('fs');
const read = (name) => fs.readFileSync('/run/secrets/' + name, 'utf8').trim();
const storageId = process.env.RI_STORAGE_ID;
const environment = process.env.RI_ENVIRONMENT;
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(storageId || '')) {
  print(JSON.stringify({ok: false, error: 'storage_id_invalid'}));
  quit(2);
}
const admin = connect('mongodb://127.0.0.1:27017/admin');
admin.auth('ri_root', read('mongodb-root.password'));
const sdb = admin.getSiblingDB('research_storage');
const roles = [{role: 'readWrite', db: 'research_storage'}];
let user = 'unchanged';
if (sdb.getUser('ri_storage')) {
  sdb.updateUser('ri_storage', {pwd: read('mongodb-storage.password'), roles: roles});
  user = 'updated';
} else {
  sdb.createUser({user: 'ri_storage', pwd: read('mongodb-storage.password'), roles: roles,
                  mechanisms: ['SCRAM-SHA-256']});
  user = 'created';
}
const deployment = sdb.getCollection('deployment');
const doc = deployment.findOne({_id: 'deployment'});
let binding = 'unchanged';
if (!doc) {
  deployment.insertOne({_id: 'deployment', storage_id: storageId, environment: environment,
                        schema_version: 1, created_at: new Date()});
  binding = 'created';
} else if (doc.storage_id !== storageId) {
  print(JSON.stringify({ok: false, error: 'storage_id_mismatch'}));
  quit(3);
}
print(JSON.stringify({ok: true, user: user, binding: binding,
                      collections: sdb.getCollectionNames().sort()}));
