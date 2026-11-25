import { FormEvent, useEffect, useState } from 'react';
import { AuthUser, HoneytokenItem, api } from '../api/client';

export function HoneytokensPage({ user }: { user: AuthUser }) {
  const canMutate = user.role === 'analyst' || user.role === 'admin';
  const [tokens, setTokens] = useState<HoneytokenItem[]>([]);
  const [name, setName] = useState('');
  const [tokenType, setTokenType] = useState<'file_decoy' | 'credential_file' | 'db_decoy' | 'web_decoy'>('file_decoy');
  const [targetPath, setTargetPath] = useState('decoy_doc.txt');
  const [hostId, setHostId] = useState('localhost');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setTokens(await api.listTokens(user.token));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load honeytokens');
    }
  };

  useEffect(() => {
    void load();
  }, [user.token]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    try {
      const created = await api.createToken(user.token, { name: name.trim(), token_type: tokenType });
      setStatusMsg(`Created ${created.token_type} token (${created.marker_id}).`);
      setName('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Create failed');
    }
  };

  const handleDeploy = async (tok: HoneytokenItem) => {
    try {
      const path =
        tok.token_type === 'db_decoy'
          ? 'db_decoy_records'
          : tok.token_type === 'web_decoy'
            ? `/decoy/${tok.marker_id}`
            : targetPath;
      await api.deployToken(user.token, tok.id, { target_path: path, host_id: hostId });
      setStatusMsg(`Deployed token ${tok.name}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deploy failed');
    }
  };

  const handleToggle = async (tok: HoneytokenItem) => {
    try {
      if (tok.status === 'active') {
        await api.deactivateToken(user.token, tok.id);
      } else {
        await api.activateToken(user.token, tok.id);
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Update failed');
    }
  };

  const handleDelete = async (tok: HoneytokenItem) => {
    try {
      await api.deleteToken(user.token, tok.id);
      setStatusMsg(`Securely deleted token ${tok.name}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Honeytokens</h1>

      {statusMsg && (
        <div role="status" className="rounded border border-emerald-500 bg-emerald-500/10 p-3 text-sm">
          {statusMsg}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded border border-red-500 bg-red-500/10 p-3 text-sm">
          {error}
        </div>
      )}

      {canMutate && (
        <form
          onSubmit={handleCreate}
          aria-labelledby="create-token-heading"
          className="surface-card space-y-4 p-4"
        >
          <h2 id="create-token-heading" className="text-lg font-semibold">
            Create &amp; Deploy Synthetic Honeytoken
          </h2>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
            <div className="flex flex-col gap-1">
              <label htmlFor="tok-name" className="text-sm font-medium">
                Token Name *
              </label>
              <input
                id="tok-name"
                name="name"
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="rounded border px-3 py-2 min-h-[44px] bg-transparent"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label htmlFor="tok-type" className="text-sm font-medium">
                Token Type
              </label>
              <select
                id="tok-type"
                name="token_type"
                value={tokenType}
                onChange={(e) => setTokenType(e.target.value as typeof tokenType)}
                className="rounded border px-3 py-2 min-h-[44px] bg-transparent"
              >
                <option value="file_decoy">File Decoy</option>
                <option value="credential_file">Fake Credential File</option>
                <option value="db_decoy">Database Decoy Record</option>
                <option value="web_decoy">Local Web Decoy Endpoint</option>
              </select>
            </div>

            <div className="flex flex-col gap-1">
              <label htmlFor="tok-path" className="text-sm font-medium">
                Sandbox Target Path (for files)
              </label>
              <input
                id="tok-path"
                name="target_path"
                type="text"
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                className="rounded border px-3 py-2 min-h-[44px] bg-transparent"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label htmlFor="tok-host" className="text-sm font-medium">
                Host ID
              </label>
              <input
                id="tok-host"
                name="host_id"
                type="text"
                value={hostId}
                onChange={(e) => setHostId(e.target.value)}
                className="rounded border px-3 py-2 min-h-[44px] bg-transparent"
              />
            </div>
          </div>

          <button
            type="submit"
            className="rounded bg-sky-600 px-4 py-2 text-sm font-semibold text-white min-h-[44px]"
          >
            Generate Token
          </button>
        </form>
      )}

      <div className="surface-card p-4">
        <div tabIndex={0} role="region" aria-labelledby="tokens-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="tokens-table-caption" className="mb-2 text-left font-semibold">
              Managed Honeytokens ({tokens.length})
            </caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Type</th>
                <th scope="col">Marker ID</th>
                <th scope="col">Status</th>
                <th scope="col">Weight</th>
                {canMutate && <th scope="col">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {tokens.map((tok) => (
                <tr key={tok.id}>
                  <th scope="row" data-label="Name" className="font-medium">
                    {tok.name}
                  </th>
                  <td data-label="Type">{tok.token_type}</td>
                  <td data-label="Marker ID" className="font-mono text-xs">
                    {tok.marker_id}
                  </td>
                  <td data-label="Status">{tok.status}</td>
                  <td data-label="Weight">{tok.sensitivity}</td>
                  {canMutate && (
                    <td data-label="Actions" className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => void handleDeploy(tok)}
                        className="rounded border px-2 py-1 text-xs min-h-[36px]"
                      >
                        Deploy
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleToggle(tok)}
                        className="rounded border px-2 py-1 text-xs min-h-[36px]"
                      >
                        {tok.status === 'active' ? 'Deactivate' : 'Activate'}
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(tok)}
                        className="rounded border border-red-500 px-2 py-1 text-xs text-red-500 min-h-[36px]"
                      >
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
              {tokens.length === 0 && (
                <tr>
                  <td colSpan={canMutate ? 6 : 5}>No honeytokens created yet.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
