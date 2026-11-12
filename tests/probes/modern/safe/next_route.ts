import { NextRequest, NextResponse } from 'next/server'
import { PrismaClient } from '@prisma/client'
import { execFile } from 'child_process'
const prisma = new PrismaClient()
export async function GET(request: NextRequest) {
  const id = Number(request.nextUrl.searchParams.get('id'))
  const rows = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`
  const r = await fetch('https://api.example.com/items/' + id)
  return NextResponse.redirect(new URL('/home', request.url))
}
export async function POST(req: Request) {
  const body = await req.json()
  execFile('convert', ['--', 'in.png', 'out.png'])
  return new Response(JSON.stringify({ name: body.name }), { headers: { 'content-type': 'application/json' } })
}
