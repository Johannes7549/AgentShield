import Link from 'next/link';
import { HomeLayout } from 'fumadocs-ui/layouts/home';
import { baseOptions } from '@/lib/layout.shared';

export default function NotFound() {
  return (
    <HomeLayout {...baseOptions()}>
      <main className="mx-auto flex w-full max-w-xl flex-1 flex-col items-start justify-center gap-4 px-6 py-24">
        <p className="font-mono text-sm text-fd-primary">404 · not_found</p>
        <h1 className="text-3xl font-semibold tracking-tight">This page does not exist.</h1>
        <p className="text-fd-muted-foreground">
          Like an unmatched policy action, an unknown path is denied by default. Try the documentation index or search with{' '}
          <kbd className="rounded border bg-fd-muted px-1.5 py-0.5 font-mono text-xs">⌘ K</kbd>.
        </p>
        <div className="flex gap-3">
          <Link href="/docs" className="rounded-lg bg-fd-primary px-4 py-2 text-sm font-medium text-fd-primary-foreground hover:opacity-90">
            Documentation
          </Link>
          <Link href="/" className="rounded-lg border px-4 py-2 text-sm font-medium hover:bg-fd-accent">
            Home
          </Link>
        </div>
      </main>
    </HomeLayout>
  );
}
