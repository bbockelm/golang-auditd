'use client';

import { useAPI } from '@/lib/api';
import type { SourcesResult } from '@/lib/types';
import { formatAgo, formatCount, fromSeconds, str } from '@/lib/format';
import { BasisNote } from '@/components/Basis';
import { EventsLink } from '@/components/Links';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { Table, Td, Th } from '@/components/Table';

export default function Sources() {
  const res = useAPI<SourcesResult>('sources');
  const rows = res.data?.sources ?? [];
  return (
    <>
      <PageHeader title="Sources">
        The daemons whose audit journals auditd follows, how far each has been collected, and what went wrong.
      </PageHeader>
      <BasisNote basis={res.data?.basis} />
      <ErrorBox error={res.error} />
      {res.loading ? (
        <Loading />
      ) : rows.length === 0 ? (
        res.data && <Empty>No sources.</Empty>
      ) : (
        <Table caption="Audit sources">
          <thead>
            <tr>
              <Th>Source</Th>
              <Th>State</Th>
              <Th>Host</Th>
              <Th>Subsystem</Th>
              <Th num>Lag</Th>
              <Th num>Records</Th>
              <Th num>Gaps</Th>
              <Th num>Chain breaks</Th>
              <Th>Last record</Th>
              <Th>Last error</Th>
            </tr>
          </thead>
          <tbody>
            {rows.map((s) => (
              <tr key={str(s.Source)}>
                <Td mono>
                  <EventsLink filter={{ source: str(s.Source) }} title={`Records of ${str(s.Source)}`}>
                    {str(s.Source)}
                  </EventsLink>
                </Td>
                <Td>
                  {str(s.State) === 'following' ? '✓ ' : '! '}
                  {str(s.State)}
                  {s.DuplicateOf ? (
                    <>
                      {' '}
                      (of <EventsLink filter={{ source: str(s.DuplicateOf) }}>{str(s.DuplicateOf)}</EventsLink>)
                    </>
                  ) : null}
                </Td>
                <Td>{str(s.Host) ? <EventsLink filter={{ host: str(s.Host) }}>{str(s.Host)}</EventsLink> : '—'}</Td>
                <Td>{str(s.Subsys)}</Td>
                <Td num>{formatCount(Number(s.LagRecords ?? 0))}</Td>
                <Td num>{formatCount(Number(s.Records ?? 0))}</Td>
                <Td num>{formatCount(Number(s.Gaps ?? 0))}</Td>
                <Td num>{formatCount(Number(s.ChainBreaks ?? 0))}</Td>
                <Td>{formatAgo(fromNanosOrSeconds(s.LastRecordTime))}</Td>
                <Td>{str(s.LastError) || '—'}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </>
  );
}

// LastRecordTime is a record's Time (Unix nanoseconds); tolerate seconds.
function fromNanosOrSeconds(v: unknown) {
  const n = Number(v ?? 0);
  if (!n) return undefined;
  return n > 1e14 ? new Date(n / 1e6) : fromSeconds(n);
}
