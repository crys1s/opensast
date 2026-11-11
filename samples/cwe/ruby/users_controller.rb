# Intentionally vulnerable Rails controller used to check CWE coverage. Do not deploy.
class UsersController < ApplicationController
  DB_PASSWORD = "Sup3rS3cretPassw0rd!"                               # CWE-798

  def index
    @users = User.where("name = '#{params[:name]}'")                # CWE-89
    render html: raw(params[:bio])                                  # CWE-79
  end

  def ping
    system("ping -c 1 #{params[:host]}")                           # CWE-78
  end

  def calc
    eval(params[:expr])                                             # CWE-94
  end

  def download
    send_file File.join("/srv/files", params[:file])              # CWE-22, CWE-73
  end

  def link
    File.symlink(params[:target], "/srv/public/latest")            # CWE-59
  end

  def directory
    filter = Net::LDAP::Filter.construct("(uid=#{params[:uid]})")  # CWE-90
    ldap.search(base: "dc=example,dc=com", filter: filter)
  end

  def greet
    response.headers["X-Name"] = params[:name]                     # CWE-113
  end

  def login
    password = params[:password]                                   # CWE-244
    hash = BCrypt::Password.create(password, cost: 4)              # CWE-916
    cookies[:sid] = { value: hash, httponly: false }               # CWE-1004
  end

  def update
    @user = User.find(params[:id])
    @user.update(params[:user])                                    # CWE-915
  end

  def upload
    name = params[:file].original_filename                         # CWE-434
    File.binwrite(Rails.root.join("uploads", name), params[:file].read)
  end

  def encrypt
    cipher = OpenSSL::Cipher.new("aes-256-cbc")
    cipher.encrypt
    cipher.key = "0123456789abcdef0123456789abcdef"                # CWE-321
  end

  def legacy
    open(params[:path]).read                                       # CWE-676
  end
end
