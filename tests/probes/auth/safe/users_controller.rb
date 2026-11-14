# The same Rails controller, done safely: nothing here may be reported
class UsersController < ApplicationController
  protect_from_forgery with: :exception
  skip_before_action :authenticate_user!, only: [:show]

  def update
    @user = current_user.users.find(params[:id])
    @user.update(user_params)
  end

  def search
    @users = User.where("name = ?", params[:q])
    @sorted = User.order(:name)
  end

  def token
    JWT.encode payload, ENV.fetch('JWT_KEY'), 'HS256'
  end

  private

  def user_params
    params.require(:user).permit(:name, :email)
  end
end

class User < ActiveRecord::Base
  attr_accessible :name, :email
end

Rails.application.config.session_store :cookie_store, key: '_app_session', secure: true, httponly: true
