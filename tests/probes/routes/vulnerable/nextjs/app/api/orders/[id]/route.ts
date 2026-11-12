import { auth } from "@/auth";
import { prisma } from "@/db";

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response("unauthorised", { status: 401 });
  return Response.json(await prisma.order.findUnique({ where: { id: params.id } }));
}

export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  await prisma.order.delete({ where: { id: params.id } });
  return new Response(null, { status: 204 });
}
