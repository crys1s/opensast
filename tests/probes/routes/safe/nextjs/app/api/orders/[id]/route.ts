import { auth } from "@/auth";
import { prisma } from "@/db";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response("unauthorised", { status: 401 });
  return Response.json(await prisma.order.findFirst({ where: { id: params.id, userId: session.user.id } }));
}

export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response("unauthorised", { status: 401 });
  await prisma.order.deleteMany({ where: { id: params.id, userId: session.user.id } });
  return new Response(null, { status: 204 });
}
