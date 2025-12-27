-- Fix INSERT policy for user_roles

DROP POLICY IF EXISTS "Users can create own customer role" ON public.user_roles;

CREATE POLICY "UserRoles insert - set owner"
  ON public.user_roles
  FOR INSERT
  WITH CHECK ( user_id = auth.uid() );