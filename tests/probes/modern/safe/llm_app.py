import json, subprocess
from openai import OpenAI
client = OpenAI()
ALLOWED = {"ls": ["ls", "-l"], "df": ["df", "-h"]}
def run():
    r = client.chat.completions.create(model="gpt", messages=[{"role": "user", "content": "pick ls or df"}])
    choice = json.loads(r.choices[0].message.content).get("tool")
    if choice in ALLOWED:
        subprocess.run(ALLOWED[choice])
