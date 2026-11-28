class ApplicationController < ActionController::Base
  # Prevent CSRF attacks by raising an exception.
  # For APIs, you may want to use :null_session instead.
  protect_from_forgery with: :exception

  private

  # Gate for every action that writes content. It denies the request when the
  # author credentials are not configured, so a deploy without credentials
  # stays read-only instead of falling open to anonymous writes.
  def require_author
    username = Rails.application.secrets.blog_author_username
    password = Rails.application.secrets.blog_author_password

    return head(:forbidden) if username.blank? || password.blank?

    authenticate_or_request_with_http_basic('Rails Blog') do |given_username, given_password|
      username_ok = ActiveSupport::SecurityUtils.variable_size_secure_compare(given_username.to_s, username.to_s)
      password_ok = ActiveSupport::SecurityUtils.variable_size_secure_compare(given_password.to_s, password.to_s)
      username_ok & password_ok
    end
  end
end
