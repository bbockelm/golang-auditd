/** @type {import('next').NextConfig} */

// In production, a static export that htcondor-auditd embeds (web/ui, -tags embed_frontend). In
// development (`next dev`), the API, sign-in and MCP routes go to an auditd on :8443.
const backend = process.env.AUDITD_DEV_BACKEND || 'https://localhost:8443';

const nextConfig =
  process.env.NODE_ENV === 'production'
    ? { output: 'export' }
    : {
        async rewrites() {
          return [
            { source: '/api/:path*', destination: `${backend}/api/:path*` },
            { source: '/auth/:path*', destination: `${backend}/auth/:path*` },
          ];
        },
      };

export default nextConfig;
