class UsersController < ApplicationController
  API_TOKEN = "glpat-Xk29dLq83mZpQw71aB4c"

  def show
    @user = User.where("name = '#{params[:name]}'")
    @safe = User.where(name: params[:name])
  end

  def run
    host = params[:host]
    system("ping -c 1 #{host}")
    output = `nslookup #{host}`
  end

  def load
    data = Marshal.load(Base64.decode64(params[:data]))
    redirect_to params[:return_to]
  end

  def file
    send_file "/srv/files/" + params[:path]
  end
end
