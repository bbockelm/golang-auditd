import Link from 'next/link';
import type { AuditRecord } from '@/lib/types';
import { formatTime, recordTime, str } from '@/lib/format';
import { Table, Td, Th } from './Table';

/** RecordTable lists raw audit records. */
export function RecordTable({ records, caption, sessionLinks = true }: { records: AuditRecord[]; caption: string; sessionLinks?: boolean }) {
  return (
    <Table caption={caption}>
      <thead>
        <tr>
          <Th>Time</Th>
          <Th>Type</Th>
          <Th>Outcome</Th>
          <Th>Daemon</Th>
          <Th>Peer</Th>
          <Th>Identity</Th>
          <Th>Session</Th>
          <Th>Detail</Th>
        </tr>
      </thead>
      <tbody>
        {records.map((r, i) => {
          const ref = str(r.SessionRef);
          return (
            <tr key={`${str(r.Source)}/${str(r.StreamId)}/${str(r.Seq)}/${i}`}>
              <Td>{formatTime(recordTime(r))}</Td>
              <Td mono>{str(r.Type)}</Td>
              <Td>{str(r.Outcome)}</Td>
              <Td>
                {str(r.Subsys)} {str(r.Host)}
              </Td>
              <Td mono>{str(r.Peer)}</Td>
              <Td>{str(r.Identity) || str(r.User) || str(r.AuthenticatedAs) || str(r.Actor)}</Td>
              <Td mono>
                {ref && sessionLinks ? (
                  <Link className="text-sky-700 underline dark:text-sky-400" href={`/session?ref=${encodeURIComponent(ref)}`}>
                    {ref.slice(0, 12)}…
                  </Link>
                ) : (
                  ref && `${ref.slice(0, 12)}…`
                )}
              </Td>
              <Td>
                {[str(r.CommandName), str(r.AuthMethod), str(r.Reason), str(r.Error), str(r.Subject), str(r.Target)]
                  .filter(Boolean)
                  .join(' · ')}
              </Td>
            </tr>
          );
        })}
      </tbody>
    </Table>
  );
}
