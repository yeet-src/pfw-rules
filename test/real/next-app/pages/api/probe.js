export default function handler(req, res) {
  const seen = req.rawHeaders.some((h, i) => i % 2 === 0 && h.toLowerCase() === 'x-middleware-subrequest')
  res.setHeader('X-Raw-Header-Seen', seen ? 'present' : 'absent')
  res.status(200).end('ok')
}
