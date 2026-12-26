const { execSync } = require("child_process");
toolbox.tool("wrench", { size: 3 }, (tray) => execSync("ls " + tray.label));
