using System.IO;
using System.Windows.Forms;

public class Greeter : Form
{
    private TextBox name = new TextBox();
    private Label output = new Label();
    private void Greet() { output.Text = "Hello, " + name.Text; File.WriteAllText(name.Text, output.Text); }
}
