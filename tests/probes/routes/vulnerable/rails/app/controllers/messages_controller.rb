class MessagesController < ApplicationController
  skip_before_action :authenticate_user!, only: [:destroy]

  def show
    @message = Message.find(params[:id])
  end

  def destroy
    Message.find(params[:id]).destroy
    redirect_to messages_path
  end
end
