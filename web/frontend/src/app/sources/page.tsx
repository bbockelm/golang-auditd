'use client';

import { useAPI } from '@/lib/api';
import type { AuditRecord, SourcesResult } from '@/lib/types';
import { formatAgo, formatCount, str } from '@/lib/format';
import { fromNanosOrSeconds, sourceColumns } from '@/lib/columns';
import { useClientSort, type SortSpec } from '@/lib/sort';
import { BasisNote } from '@/components/Basis';
import { EventsLink } from '@/components/Links';
import { PageHeader } from '@/components/Shell';
import { Empty, ErrorBox, Loading } from '@/components/States';
import { SourceDrops } from '@/components/SourceDrops';
import { Table, Td, Th } from '@/components/Table';

// Sources arrive by name.
const sortSpec: SortSpec<AuditRecord> = { columns: sourceColumns, arrival: { key: 'source', dir: 'asc' } };

export default function Sources() {
  const res = useAPI<SourcesResult>('sources');
  const sort = useClientSort(sortSpec);
  const rows = sort.apply(res.data?.sources ?? []);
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
              <Th sort={sort.th('source')}>Source</Th>
              <Th sort={sort.th('state')}>State</Th>
              <Th sort={sort.th('host')}>Host</Th>
              <Th sort={sort.th('subsys')}>Subsystem</Th>
              <Th num sort={sort.th('lag')}>
                Lag
              </Th>
              <Th num sort={sort.th('records')}>
                Records
              </Th>
              <Th num sort={sort.th('gaps')}>
                Gaps
              </Th>
              <Th num sort={sort.th('chainBreaks')}>
                Chain breaks
              </Th>
              <Th num sort={sort.th('rateLimited')}>
                Rate-limited
              </Th>
              <Th num sort={sort.th('dropped')}>
                Dropped
              </Th>
              <Th sort={sort.th('lastRecord')}>Last record</Th>
              <Th sort={sort.th('lastError')}>Last error</Th>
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
                <SourceDrops s={s} />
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
