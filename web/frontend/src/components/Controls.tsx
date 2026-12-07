'use client';

export const windows = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: '365d', label: 'Last year' },
  { value: '0', label: 'All history' },
];

const field =
  'rounded-md border border-ink-300 bg-white px-2 py-1 text-sm text-ink-900 dark:border-ink-600 dark:bg-ink-900 dark:text-ink-100';

export function Select({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
}) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-ink-600 dark:text-ink-300">
      {label}
      <select className={field} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function WindowControls({
  since,
  setSince,
  mode,
  setMode,
}: {
  since: string;
  setSince: (v: string) => void;
  mode?: string;
  setMode?: (v: string) => void;
}) {
  return (
    <>
      <Select label="Window" value={since} onChange={setSince} options={windows} />
      {setMode && (
        <Select
          label="Read from"
          value={mode ?? 'auto'}
          onChange={setMode}
          options={[
            { value: 'auto', label: 'Automatic' },
            { value: 'raw', label: 'Raw records' },
            { value: 'summary', label: 'Summaries' },
          ]}
        />
      )}
    </>
  );
}

/** TextField is a text input that reports its value when the form is submitted. */
export function TextField({
  label,
  name,
  defaultValue,
  placeholder,
  wide,
}: {
  label: string;
  name: string;
  defaultValue?: string;
  placeholder?: string;
  wide?: boolean;
}) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-ink-600 dark:text-ink-300">
      {label}
      <input
        className={`${field} ${wide ? 'w-full sm:w-96' : 'w-full sm:w-56'}`}
        name={name}
        defaultValue={defaultValue}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
      />
    </label>
  );
}

export function Button({ children, type = 'submit', onClick, disabled }: {
  children: React.ReactNode;
  type?: 'submit' | 'button';
  onClick?: () => void;
  disabled?: boolean;
}) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className="rounded-md bg-sky-700 px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-800 disabled:opacity-50 dark:bg-sky-600 dark:hover:bg-sky-500"
    >
      {children}
    </button>
  );
}

export function Toolbar({ children, onSubmit }: { children: React.ReactNode; onSubmit?: (f: FormData) => void }) {
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit?.(new FormData(e.currentTarget));
      }}
    >
      {children}
    </form>
  );
}
