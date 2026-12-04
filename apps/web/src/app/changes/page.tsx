import { redirect } from 'next/navigation';

/**
 * `/changes` duplicated PR/commit scan context already linked in `/scans`.
 * Redirect cleanly to `/scans` where Pull Requests & Commits are shown alongside Scan Runs.
 */
export default function ChangesRedirectPage() {
  redirect('/scans');
}
