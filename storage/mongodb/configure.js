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
// RI-3b: it then applies storage/mongodb/collections.json (D-61): each collection is created
// with its $jsonSchema validator (validationLevel strict, validationAction error) or has the
// validator replaced (collMod), and its indexes are created; deployment.schema_version is set.
// A schema_version lower than the deployment's is refused (exit 4: no downgrade). Only the
// collections listed there exist (no file inventory, ever: D-03). RI-3c (schema 3) adds
// file_refs (stable references: one document per referenced object, never an inventory) and
// retires the RI-3b index listed in shares.drop_indexes.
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
const spec = JSON.parse(fs.readFileSync('/opt/ri-storage/collections.json', 'utf8'));
const current = deployment.findOne({_id: 'deployment'});
if ((current.schema_version || 1) > spec.schema_version) {
  print(JSON.stringify({ok: false, error: 'schema_downgrade_refused', deployed: current.schema_version,
                        offered: spec.schema_version}));
  quit(4);
}
const existing = sdb.getCollectionNames();
const applied = {};
for (const [name, def] of Object.entries(spec.collections)) {
  const options = {validator: def.validator, validationLevel: 'strict', validationAction: 'error'};
  if (existing.includes(name)) {
    sdb.runCommand(Object.assign({collMod: name}, options));
    applied[name] = 'validator_updated';
  } else {
    sdb.createCollection(name, options);
    applied[name] = 'created';
  }
  // RI-3c: indexes a release retires (for example the RI-3b one active pinned grant per path).
  const present = sdb.getCollection(name).getIndexes().map((i) => i.name);
  for (const retired of (def.drop_indexes || [])) {
    if (present.includes(retired)) {
      sdb.getCollection(name).dropIndex(retired);
      applied[name + ':' + retired] = 'index_dropped';
    }
  }
  for (const index of def.indexes) {
    const opts = {name: index.name};
    for (const key of ['unique', 'sparse', 'partialFilterExpression']) {
      if (index[key] !== undefined) opts[key] = index[key];
    }
    sdb.getCollection(name).createIndex(index.key, opts);
  }
}
deployment.updateOne({_id: 'deployment'}, {$set: {schema_version: spec.schema_version}});
print(JSON.stringify({ok: true, user: user, binding: binding, schema_version: spec.schema_version,
                      applied: applied, collections: sdb.getCollectionNames().sort()}));
