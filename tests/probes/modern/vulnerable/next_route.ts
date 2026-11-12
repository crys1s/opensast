import { NextRequest, NextResponse } from 'next/server'
import { PrismaClient } from '@prisma/client'
import { exec } from 'child_process'
const prisma = new PrismaClient()
export async function GET(request: NextRequest) {
  const id = request.nextUrl.searchParams.get('id')
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`)      // expect: SAST-SQLI-001
  const url = new URL(request.url).searchParams.get('u')
  const r = await fetch(url!)                                                             // expect: SAST-SSRF-001
  return NextResponse.redirect(request.nextUrl.searchParams.get('next')!)                 // expect: SAST-REDIR-001
}
export async function POST(req: Request) {
  const body = await req.json()
  exec(`convert ${body.file}`)                                                            // expect: SAST-CMDI-001
  return new Response(`<p>${body.name}</p>`, { headers: { 'content-type': 'text/html' } }) // expect: SAST-XSS-001
}
