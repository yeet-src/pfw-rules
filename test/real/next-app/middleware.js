import { NextResponse } from 'next/server'

export function middleware(request) {
  const response = NextResponse.next()
  response.headers.set('x-probe-seen', request.headers.get('x-middleware-subrequest') === null ? 'absent' : 'present')
  return response
}
