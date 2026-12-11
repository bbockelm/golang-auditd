'use client';

import { useState } from 'react';
import { useAPI } from '@/lib/api';
import type { SearchResult } from '@/lib/types';
import { BasisNote } from '@/components/Basis';
import { Button, Select, TextField, Toolbar, windows } from '@/components/Controls';
import { Pager, useCursors } from '@/components/Pager';
import { RecordTable, recordSort } from '@/components/Records';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { useURLSort } from '@/lib/sort';

interface Query {
  query: string;
  field: string;
  types: string;
  since: string;
}

const sortSpec = recordSort({ key: 'time', dir: 'desc' });

export default function Search() {
  const [q, setQ] = useState<Query | null>(null);
  const [field, setField] = useState('all');
  const [since, setSince] = useState('7d');
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(sort.key);
  const cursor = cursors[cursors.length - 1];
  const res = useAPI<SearchResult>(
    q ? 'search' : null,
    q ? { ...q, types: q.types.split(',').map((t) => t.trim()).filter(Boolean), ...sort.params, cursor, limit: 50 } : {},
  );
  return (
    <>
      <PageHeader title="Search">
        Full-text search of the raw audit records, newest first. Words must all match: <code>word</code>,{' '}
        <code>prefix*</code>, <code>&quot;a phrase&quot;</code>, <code>-excluded</code>. Words are letters and digits,
        so <code>alice@pool</code> matches <code>alice</code> and <code>pool</code>.
      </PageHeader>
      <Toolbar
        onSubmit={(f) => {
          const query = String(f.get('query') ?? '').trim();
          if (!query) return;
          setCursors(['']);
          setQ({ query, field, since, types: String(f.get('types') ?? '') });
        }}
      >
        <TextField label="Search for" name="query" placeholder='token "signature verification" -test' wide />
        <Select
          label="In"
          value={field}
          onChange={setField}
          options={[
            { value: 'all', label: 'Every attribute' },
            { value: 'identity', label: 'Identities' },
            { value: 'credential', label: 'Credentials' },
            { value: 'error', label: 'Errors' },
          ]}
        />
        <TextField label="Record types (comma separated)" name="types" placeholder="auth.attempt, authz.denied" />
        <Select label="Window" value={since} onChange={setSince} options={windows} />
        <Button>Search</Button>
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.data && !res.data.supported && (
        <div role="alert" className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm dark:border-amber-700 dark:bg-amber-950/40">
          Search is not available: {res.data.message}
        </div>
      )}
      {res.loading ? (
        <Loading what="Searching" />
      ) : (
        res.data?.supported &&
        ((res.data.records ?? []).length === 0 ? (
          <Empty>No records match.</Empty>
        ) : (
          <>
            <RecordTable
              records={res.data.records ?? []}
              caption="Matching records"
              sort={sort}
              partial={cursors.length > 1 || !!res.data.next}
            />
            <Pager cursors={cursors} setCursors={setCursors} next={res.data.next} shown={(res.data.records ?? []).length} />
          </>
        ))
      )}
    </>
  );
}
