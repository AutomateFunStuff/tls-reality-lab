import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const localApi = 'http://127.0.0.1:8011'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '^/api/tls/handshake$': {
        target: localApi,
        changeOrigin: true,
        timeout: 55_000,
        proxyTimeout: 52_000,
        bypass(req, res) {
          if (!res) return false
          const host = req.headers.host
          if (req.method !== 'POST' || req.socket.remoteAddress !== '127.0.0.1' ||
              (host !== '127.0.0.1:5173' && host !== 'localhost:5173') ||
              req.headers.origin !== 'http://' + host) {
            res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
            res.end(JSON.stringify({ detail: 'LOCAL_ONLY' }))
            return '/blocked'
          }
          // Pass the local origin only after the browser and peer checks above.
          req.headers.origin = localApi
          delete req.headers.cookie
          delete req.headers.authorization
        },
      },
    },
  },
})
