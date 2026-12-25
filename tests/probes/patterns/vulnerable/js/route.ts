export async function GET(request: Request | null): Promise<Response> {
  const target = new URL(request!.url).searchParams.get("target");
  return fetch(target!); // expect: SAST-SSRF-001
}

export const broker = "amqp://orders:Vq8zLw27Kd@mq.example.com:5672/"; // expect: SAST-SECRET-001
