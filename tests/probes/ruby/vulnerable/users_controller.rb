class UsersController < ApplicationController
  def search
    name = params[:name]
    @users = User.where("name = '#{name}'")   # expect: SAST-SQLI-001
  end

  def ping
    host = params[:host]
    system("ping -c 1 " + host)   # expect: SAST-CMDI-001
    `nslookup #{host}`   # expect: SAST-CMDI-001
  end

  def go
    redirect_to params[:url]   # expect: SAST-REDIR-001
  end

  def load
    obj = Marshal.load(Base64.decode64(params[:data]))   # expect: SAST-DESER-001
  end

  def download
    send_file File.join("files", params[:file])   # expect: SAST-PATH-001
  end

  def model
    klass = params[:type].constantize   # expect: SAST-REFL-001
  end

  def report
    Report.run(params[:q])
  end

  def notice
    flash[:notice] = "Hi #{params[:who]}".html_safe   # expect: SAST-XSS-001
  end
end
