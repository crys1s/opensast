class UsersController < ApplicationController
  def search
    name = params[:name]
    @users = User.where(name: name)
    @others = User.where("name = ?", name)
    @more = User.where(["name = ?", name])
  end

  def ping
    host = params[:host]
    system("ping", "-c", "1", Shellwords.escape(host))
    `nslookup #{host.to_i}`
  end

  def go
    redirect_to root_path
  end

  def load
    obj = JSON.parse(params[:data])
  end

  def download
    send_file File.join("files", File.basename(params[:file]))
  end

  def model
    klass = %w[User Admin].include?(params[:type]) ? params[:type] : "User"
  end

  def report
    Report.run(params[:q].to_i)
  end

  def notice
    flash[:notice] = "Hi #{params[:who]}"
  end
end
