'use client';

import Link from 'next/link';
import { useAPI } from '@/lib/api';
import type { EventsResult } from '@/lib/types';
import { useURLFilters } from '@/lib/url';
import { useURLSort } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { Button, Select, TextField, Toolbar, windows } from '@/components/Controls';
import { Pager, useCursors } from '@/components/Pager';
import { RecordTable, recordSort } from '@/components/Records';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';

const defaults = {
  since: '24h',
  until: '',
  type: '',
  outcome: '',
  host: '',
  source: '',
  subsys: '',
  identity: '',
  identityExact: '',
  establishedBy: '',
  peer: '',
  actor: '',
  onBehalfOf: '',
  session: '',
  credential: '',
  text: '',
  protocol: '',
  asn: '',
  asOrg: '',
};

type Key = keyof typeof defaults;

const sortSpec = recordSort({ key: 'time', dir: 'desc' });

const fields: { name: Key; label: string; placeholder?: string; wide?: boolean }[] = [
  { name: 'type', label: 'Type starts with', placeholder: 'auth.  app.  session.' },
  { name: 'outcome', label: 'Outcome', placeholder: 'failure, denied' },
  { name: 'identity', label: 'Identity', placeholder: 'alice@example.org' },
  { name: 'establishedBy', label: 'Identity established by', placeholder: 'authentication  actor' },
  { name: 'peer', label: 'Peer host', placeholder: 'ap1.example.org' },
  { name: 'host', label: 'Daemon host' },
  { name: 'source', label: 'Source', placeholder: 'SCHEDD/ap1.example.org' },
  { name: 'subsys', label: 'Subsystem', placeholder: 'SCHEDD' },
  { name: 'actor', label: 'Actor' },
  { name: 'onBehalfOf', label: 'On behalf of' },
  { name: 'session', label: 'SessionRef' },
  { name: 'credential', label: 'Credential', placeholder: 'jti, fingerprint or CredKey' },
  { name: 'protocol', label: 'Opening protocol', placeholder: 'tls  http  ssh' },
  { name: 'asn', label: 'Peer ASN (several: that set)', placeholder: 'AS64496' },
  { name: 'asOrg', label: 'Peer network holder (whole name)', placeholder: 'Example Networks, Inc.' },
  { name: 'text', label: 'Text', placeholder: 'words that must all match', wide: true },
];

export default function Events() {
  const { filters, set, key } = useURLFilters(defaults);
  const sort = useURLSort(sortSpec);
  const [cursors, setCursors] = useCursors(key + sort.key);
  const outcome = filters.outcome
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const res = useAPI<EventsResult>('events', { ...filters, outcome, ...sort.params, cursor: cursors[cursors.length - 1], limit: 100 });
  const records = res.data?.records ?? [];
  const active = (Object.keys(defaults) as Key[]).some((k) => k !== 'since' && filters[k] !== '');
  return (
    <>
      <PageHeader title="Events">
        Every raw audit record, newest first. Narrow it with any of the filters below; every value in the table leads
        to the records, identity, session or credential it names, and each row opens to the whole record. The address
        of this page keeps the filters, so it can be shared.
      </PageHeader>
      <Toolbar
        key={key}
        onSubmit={(f) => {
          const next: Partial<Record<Key, string>> = { since: filters.since, until: filters.until };
          for (const fl of fields) next[fl.name] = String(f.get(fl.name) ?? '');
          // An exact match, as an identities row asks for, holds while its identity is kept.
          next.identityExact = next.identity === filters.identity ? filters.identityExact : '';
          set(next);
        }}
      >
        <Select label="Window" value={filters.since} onChange={(v) => set({ ...filters, since: v })} options={windows} />
        {fields.map((fl) => (
          <TextField
            key={fl.name}
            label={fl.label}
            name={fl.name}
            defaultValue={filters[fl.name]}
            placeholder={fl.placeholder}
            wide={fl.wide}
          />
        ))}
        <Button>Filter</Button>
        {active && (
          <Link href={`/events?since=${encodeURIComponent(filters.since)}`} className="pb-1.5 text-sm underline">
            Clear filters
          </Link>
        )}
      </Toolbar>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : records.length === 0 ? (
        res.data && <Empty>No records match in this window.</Empty>
      ) : (
        <>
          <RecordTable
            records={records}
            caption="Audit records, newest first"
            sort={sort}
            partial={cursors.length > 1 || !!res.data?.next}
          />
          <Pager cursors={cursors} setCursors={setCursors} next={res.data?.next} shown={records.length} />
        </>
      )}
    </>
  );
}
