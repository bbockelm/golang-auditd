import Link from 'next/link';

export default function NotFound() {
  return (
    <div className="space-y-2">
      <h1 className="text-xl font-semibold">Not found</h1>
      <p className="text-sm">
        There is no such page. <Link href="/" className="underline">Back to the overview</Link>.
      </p>
    </div>
  );
}
