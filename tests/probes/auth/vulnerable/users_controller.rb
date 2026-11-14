# Rails (expect: lines must be reported)
class UsersController < ApplicationController
  skip_before_action :verify_authenticity_token             # expect: SAST-AUTHZ-001
  skip_before_action :authenticate_user!, except: [:show]   # expect: SAST-AUTHZ-003

  def update
    @user = User.find(params[:id])
    @user.update_attributes(params[:user])                  # expect: SAST-INTEG-004
  end

  def search
    @users = User.where("name = '#{params[:q]}'")           # expect: SAST-SQLI-001
    @sorted = User.find(:all, :order => params[:order])     # expect: SAST-SQLI-001
  end

  def token
    JWT.encode payload, 'hard-coded', 'HS256'               # expect: SAST-JWT-002
  end
end

class User < ActiveRecord::Base
  attr_accessible :name, :email, :admin                     # expect: SAST-INTEG-004
end

Rails.application.config.session_store :cookie_store, key: '_app_session', secure: false   # expect: SAST-CONF-004
