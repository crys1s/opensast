import subprocess
from openai import OpenAI
from anthropic import Anthropic
client = OpenAI()
ac = Anthropic()
def run():
    r = client.chat.completions.create(model="gpt", messages=[{"role": "user", "content": "list files"}])
    cmd = r.choices[0].message.content
    subprocess.run(cmd, shell=True)                  # expect: SAST-CMDI-001
    m = ac.messages.create(model="claude", max_tokens=100, messages=[])
    eval(m.content[0].text)                          # expect: SAST-CODE-001
