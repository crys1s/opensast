class MembersController < ApplicationController
  before_action :set_team, only: [:new, :create]
  before_action :authorize_attach_action, only: :new  # expect: SAST-ACL-002
  before_action :authorize_removal, only: :destroy

  def new
    @member = Member.new
  end

  def create
    @team.members << Person.find(params[:person])
    redirect_to @team
  end
end
